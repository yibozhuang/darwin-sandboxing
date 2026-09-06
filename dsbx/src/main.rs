// SPDX-License-Identifier: MIT

//! dsbx — a per-process sandbox + resource supervisor for stock macOS.
//!
//! Composes documented public interfaces: Seatbelt (sandbox_init) for isolation,
//! setrlimit + QoS for hard limits, and a polling monitor for the soft memory /
//! CPU ceilings that macOS has no public hard cap for.

mod control;
mod daemon;
mod interpose;
mod monitor;
mod oci;
mod policy;
mod sandbox;
mod spawn;
mod state;
// `sys` lives in this crate's library half so the agent can sample a sandbox's process
// group without shelling out — one definition of the kernel structs, not two.
use dsbx::sys;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use policy::Policy;
use std::path::PathBuf;
use std::process::exit;

/// Carries the launcher's allowed set from the supervisor's memory into the exec helper. Internal
/// to a single fork+exec — never inherited by the sandboxed workload, and never a substitute for
/// the `--allow-ro`/`--allow-rw` flags, which remain the only way to *declare* one.
pub const ALLOWED_SET_VAR: &str = "DSBX_ALLOWED_SET";

#[derive(Parser)]
#[command(
    name = "dsbx",
    version,
    about = "Per-process sandbox + resource supervisor for macOS"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a command (foreground, or detached with --detach). Source is one of
    /// --policy (TOML), --bundle (OCI dir), or --oci (OCI config.json).
    Run {
        /// Path to a TOML policy file.
        #[arg(short, long)]
        policy: Option<PathBuf>,
        /// OCI bundle directory (reads <dir>/config.json).
        #[arg(short = 'b', long)]
        bundle: Option<PathBuf>,
        /// Path to an OCI config.json file directly.
        #[arg(long)]
        oci: Option<PathBuf>,
        /// Run detached in the background as a named sandbox.
        #[arg(short, long)]
        detach: bool,
        /// Sandbox id (detached only; default: random).
        #[arg(long)]
        id: Option<String>,
        /// Grant READ access to a host path (repeatable). Everything outside the
        /// granted set — plus the minimal system roots a dynamically linked binary
        /// needs — is denied, content AND existence.
        ///
        /// CLI-only on purpose: granting access is a permission, so it may only come
        /// from the trusted channel. A policy file (which ships inside an image) can
        /// only ever SUBTRACT, never widen.
        #[arg(long = "allow-ro")]
        allow_ro: Vec<PathBuf>,
        /// Like --allow-ro but read+write. Repeatable.
        #[arg(long = "allow-rw")]
        allow_rw: Vec<PathBuf>,
    },
    /// Create a sandbox in the frozen "created" state without starting it.
    Create {
        #[arg(short, long)]
        policy: Option<PathBuf>,
        /// OCI bundle directory (reads <dir>/config.json).
        #[arg(short = 'b', long)]
        bundle: Option<PathBuf>,
        #[arg(long)]
        oci: Option<PathBuf>,
        #[arg(long)]
        id: Option<String>,
    },
    /// Start a previously created sandbox.
    Start { id: String },
    /// Run a command under a sandbox's policy (same confinement), foreground.
    Exec {
        id: String,
        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },
    /// Show the state of a named sandbox.
    State {
        id: String,
        /// Machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List all sandboxes.
    List {
        /// Machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Stream live resource-usage events for a running sandbox.
    Events {
        id: String,
        /// Seconds between samples.
        #[arg(long, default_value = "5")]
        interval: u64,
    },
    /// Update a running sandbox's resource limits (memory / cpu%). Takes effect
    /// within ~1s. Pass 0 to clear a cap.
    Update {
        id: String,
        /// New memory ceiling in bytes (0 clears it).
        #[arg(long)]
        memory: Option<u64>,
        /// New CPU cap as percent of one core (0 clears it).
        #[arg(long)]
        cpu: Option<u32>,
    },
    /// Suspend a running sandbox (freeze its whole process tree).
    Pause { id: String },
    /// Resume a paused sandbox.
    Resume { id: String },
    /// Send a signal to a sandbox's process tree (default TERM).
    Kill {
        id: String,
        /// Signal name (TERM, KILL, INT, HUP, STOP, CONT) or number.
        #[arg(default_value = "TERM")]
        signal: String,
    },
    /// List the processes running inside a sandbox.
    Ps { id: String },
    /// Show live resource usage for a running sandbox (tree-wide).
    Stats { id: String },
    /// Print a sandbox's captured output (stdout by default, --stderr for stderr).
    Logs {
        id: String,
        #[arg(short = 'e', long)]
        stderr: bool,
    },
    /// Remove a sandbox's state (must be exited unless --force).
    Delete {
        id: String,
        #[arg(short, long)]
        force: bool,
    },
    /// Print the generated SBPL profile for a policy and exit (no exec).
    Profile {
        #[arg(short, long)]
        policy: PathBuf,
    },
    /// Print a starter spec to stdout. Default: native TOML policy. `--oci`
    /// emits an OCI config.json (the `spec` → edit → `run -b` workflow).
    Spec {
        #[arg(long)]
        oci: bool,
    },
    /// Print what this runtime can and cannot enforce on macOS.
    Features,
    /// Internal: apply a saved policy and exec (used by joined `exec`). Hidden.
    #[command(name = "__exec-helper", hide = true)]
    ExecHelper {
        policy_json: PathBuf,
        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },
}

const FEATURES: &str = "dsbx — macOS sandbox runtime features

Enforced (public macOS APIs):
  isolation:  seatbelt sandbox. Filesystem is an ALLOWED SET: --allow-ro/--allow-rw
              declare what the sandbox may touch; everything else is denied, content
              AND existence (only the minimal system roots stay readable so dyld can
              boot). A policy file can only subtract (deny_read) or narrow writes
              (allow_write) — never widen. Plus hide_processes, private_tmp,
              strict (+ no mach-lookup), per-port network, uid/gid drop
  hardware:   allow_gpu (Metal/GPU via narrow IOKit classes)
  resources:  rlimits (cpu_seconds, nofile, stack) [hard],
              memory + cpu% caps across the process tree [soft, live-updatable],
              background QoS tier
  lifecycle:  run/create/start/pause/resume/update/exec/kill/delete,
              detached supervisor + state registry, logs, stats/ps
  listening:  listen_ports. Set it and dsbx binds those ports on the sandbox's
              own address BEFORE confining it, hands the sockets over, and the
              profile denies the process EVERY ip bind (unix sockets excepted —
              write rules already bound those). The workload never binds, so it
              cannot pick an address: not its own, not a co-located neighbour's,
              declared or not. Kernel-checked, so a raw syscall or a stripped
              DYLD_INSERT_LIBRARIES hits the same EPERM. Costs: pre-bind socket
              options are lost, SO_REUSEPORT collapses to one socket, and a port
              you did not declare is refused rather than quietly bound.
              LIMIT: bind() is not the only way to take a port. connectx carries
              a source port and counts as network-outbound, so it slips the deny
              and can claim an UNHELD UDP port (TCP cannot — listen() gives
              EINVAL). A held port refuses it, which is why declared ports are
              pre-bound in both socket types; the residual is UDP on undeclared
              ports. allow_network=false stops it outright.
  formats:    native TOML policy; best-effort OCI bundle import (--bundle/--oci)

Cooperative, not enforced:
  bind address (DSBX_BIND_IP): an injected dylib rewrites a WILDCARD bind
              (0.0.0.0 and [::] alike — macOS sockets are dual-stack, so [::]
              would otherwise take the port on every address) to the given IP,
              which is what lets unmodified servers co-locate on standard
              ports. Seatbelt cannot pin a bind to an address (its filter takes
              only * or localhost), so on its own this is a compatibility
              mechanism, not a boundary. listen_ports above is the boundary.
  source address (DSBX_BIND_NET): the same dylib pins OUTBOUND traffic's source
              to DSBX_BIND_IP when the destination falls inside this CIDR, so a
              sandbox's own traffic carries its own address. Covers connect,
              sendto and sendmsg — a datagram socket often never connects at
              all. Scoped on purpose: pinning outside that range would send
              packets from an address with no return path.

Not available on macOS (no public equivalent):
  namespaces (pid/mount/net/user)   — no view virtualization
  hard memory/cpu ceilings          — caps are reactive (poll + signal)
  chroot                            — works but impractical (no static link, GB dyld cache)
  checkpoint/restore                — needs CRIU (Linux only)
";

/// A minimal OCI runtime-spec `config.json` (`dsbx spec --oci`). dsbx maps the
/// portable fields and ignores the Linux-only ones with warnings — mirroring the
/// workflow: `dsbx spec --oci > config.json` then `dsbx run -b .`.
const OCI_SPEC_TEMPLATE: &str = r#"{
  "ociVersion": "1.0.0",
  "process": {
    "terminal": false,
    "cwd": "/",
    "args": ["/bin/echo", "hello from dsbx"],
    "env": ["PATH=/usr/bin:/bin"],
    "rlimits": [
      { "type": "RLIMIT_NOFILE", "hard": 256, "soft": 256 }
    ]
  },
  "root": { "path": "rootfs", "readonly": true },
  "linux": {
    "resources": {
      "memory": { "limit": 536870912 },
      "cpu": { "quota": 50000, "period": 100000 }
    }
  }
}
"#;

/// A commented, runnable starter policy. Kept in sync with src/policy.rs.
const SPEC_TEMPLATE: &str = r#"# dsbx policy — generated by `dsbx spec`.
# Runs a single process bare-metal (no VM) with isolation + resource limits,
# using only public macOS APIs. Save this, edit it, then: dsbx run -p policy.toml

command = "/bin/echo"            # absolute path, or a bare name found on $PATH
args = ["hello", "from", "dsbx"]
# cwd = "/tmp"                   # optional working directory
# restart = "on-failure"        # detached only: no | on-failure[:N] | always | unless-stopped

[isolation]
# What the sandbox may touch is the ALLOWED SET, declared by whoever launches it with
# --allow-ro / --allow-rw. Everything outside it is denied (content AND existence);
# only the minimal system roots stay readable so dynamically linked binaries can start.
# This file can only ever NARROW that set:
allow_write = ["/tmp"]           # writes — granted only where they fall inside --allow-rw
# deny_read = ["~/.ssh", "~/.aws"]  # block paths outright (use real absolute paths)
private_tmp = false              # give the process a private $TMPDIR (host /tmp stays
                                 # write-denied) so sandboxes can't collide on temp files
allow_network = false            # outbound network (default: denied)
allow_exec = false               # exec OTHER binaries (default: denied).
                                 # NOTE: /bin/sh re-execs to bash — set true for shells.
# network_ports = [443]          # allow only these outbound TCP ports (+ DNS)
allow_gpu = false                # GPU/Metal access (IOKit). Required for any
                                 # GPU-accelerated workload; else "No Metal device".
hide_processes = false           # hide other processes (ps/top see nothing) — macOS's
                                 # closest thing to a PID namespace; the binary still runs.
strict = false                   # hardened bundle: hide_processes + no mach-lookup. Good
                                 # for self-contained binaries; breaks programs needing services.

# uid = 4294967294               # drop to this uid (nobody); requires running as root
# gid = 4294967294               # drop to this gid; supplementary groups are cleared
# chroot = "/path/to/root"       # chroot before exec (root; needs a populated root —
                                 # impractical on macOS)

[limits]
# Hard, kernel-enforced (setrlimit):
# cpu_seconds = 30               # RLIMIT_CPU
# max_open_files = 256           # RLIMIT_NOFILE
# max_stack_bytes = 8388608      # RLIMIT_STACK
# max_processes = 256            # RLIMIT_NPROC (per-uid)
# max_file_bytes = 1073741824    # RLIMIT_FSIZE

# Soft, enforced across the whole process tree by polling + signals:
memory_bytes = 536870912         # ~512 MiB ceiling (SIGTERM/SIGKILL on breach)
cpu_percent = 50                 # ~50% of one core (adaptive duty-cycle throttle)
background = false               # run in the background QoS tier (throttled CPU+I/O)
"#;

fn main() {
    // Hidden test helper: bind a WILDCARD on <port> and print the address actually bound.
    // Used by tests/interpose.rs to prove the bind interposer redirected the wildcard to
    // $DSBX_BIND_IP. The family argument matters as much as the rewrite does: macOS
    // sockets are dual-stack by default, so `v6` is what Go and Node do when told to
    // listen on a bare port, and it is the case that used to escape the interposer.
    // Handled before clap so it never appears in the CLI surface.
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("__bindprobe") {
        let port: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
        let family = args.get(3).map(String::as_str).unwrap_or("v4");
        match bindprobe(port, family) {
            Ok(addr) => println!("bound {addr}"),
            Err(e) => {
                eprintln!("bindprobe: {e}");
                exit(1);
            }
        }
        return;
    }
    // Hidden test helper: try to reach a unix socket. On macOS a unix socket is dialled
    // through a *network* rule, not a file rule, so "the sandbox cannot see the path" says
    // nothing about whether it can connect. Self-contained (no interpreter) so it runs
    // under a confined profile, which is exactly where the answer matters.
    if args.get(1).map(String::as_str) == Some("__unixprobe") {
        let path = args.get(2).map(String::as_str).unwrap_or("");
        match std::os::unix::net::UnixStream::connect(path) {
            Ok(_) => println!("connected {path}"),
            Err(e) => {
                eprintln!("unixprobe: refused: {e}");
                exit(1);
            }
        }
        return;
    }
    // Hidden test helper: a plain TCP connect with a timeout, reporting the outcome in words
    // rather than an exit code.
    //
    // It exists because the obvious probes cannot be used: `/usr/bin/curl` and `/usr/bin/nc`
    // are SIP-protected, so macOS strips DYLD_INSERT_LIBRARIES from them, the interposer
    // never loads, their source is never pinned, and a node's own anti-spoof rule then drops
    // their traffic. Probing a network policy with one measures SIP, not the policy. This
    // binary is not SIP-protected, so it is injected like any workload.
    if args.get(1).map(String::as_str) == Some("__tcpprobe") {
        let host = args.get(2).map(String::as_str).unwrap_or("127.0.0.1");
        let port: u16 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
        let secs: u64 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(5);
        let addr: std::net::SocketAddr = match format!("{host}:{port}").parse() {
            Ok(a) => a,
            Err(e) => {
                eprintln!("tcpprobe: bad address: {e}");
                exit(2);
            }
        };
        match std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(secs)) {
            Ok(s) => {
                let local = s
                    .local_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|_| "?".into());
                println!("CONNECTED to {addr} from {local}");
            }
            // The distinction matters: a `block drop` rule sends no RST, so a policy denial
            // shows up as a timeout, whereas nothing listening shows up as a refusal.
            Err(e) => println!("REFUSED {addr}: {} ({e})", e.kind()),
        }
        return;
    }
    // Hidden test helper: open a connection with `connectx` the way an ordinary app does —
    // no source endpoint of its own — and send, so a receiver can report the source that
    // reached it. `connect` and `connectx` are different code paths in the interposer, and
    // an app on the second one was silently unpinned until it was found in the field.
    if args.get(1).map(String::as_str) == Some("__connectxprobe") {
        let dest = args.get(2).map(String::as_str).unwrap_or("127.0.0.1");
        let port: u16 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
        match connectxprobe(dest, port) {
            Ok(()) => println!("sent"),
            Err(e) => {
                eprintln!("connectxprobe: {e}");
                exit(1);
            }
        }
        return;
    }
    // Hidden test helper: try to FORGE a source address by supplying our own IP_PKTINFO
    // control message, which is the one case the interposer deliberately declines to touch.
    // What reaches the receiver is the answer.
    if args.get(1).map(String::as_str) == Some("__forgeprobe") {
        let port: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
        let src = args.get(3).map(String::as_str).unwrap_or("127.0.0.1");
        // Optional destination: a forgery only meets the anti-spoof firewall rule when it is
        // aimed *into* the range that rule covers, so the root check has to pick it.
        let dest = args.get(4).map(String::as_str).unwrap_or("127.0.0.1");
        match forgeprobe(port, src, dest) {
            Ok(()) => println!("sent"),
            Err(e) => {
                eprintln!("forgeprobe: {e}");
                exit(1);
            }
        }
        return;
    }
    // Hidden test helper: abuse the handover itself. Each case ends by reporting the address
    // the socket actually holds, because the only unacceptable outcome is a wildcard — that
    // would take the port on every address, which is the thing all of this exists to prevent.
    if args.get(1).map(String::as_str) == Some("__handoverprobe") {
        let port: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
        let case = args.get(3).map(String::as_str).unwrap_or("double");
        match handoverprobe(port, case) {
            Ok(a) => println!("bound {a}"),
            Err(e) => {
                eprintln!("handoverprobe: {e}");
                exit(1);
            }
        }
        return;
    }
    // Hidden test helper: try to claim a UDP port WITHOUT bind(), via connectx's source
    // endpoint. `(deny network-bind)` does not cover this — connectx is classified as
    // network-outbound — so the only thing standing between a sandbox and a neighbour's UDP
    // port is that a bound port refuses the claim. This probe is how that is measured.
    if args.get(1).map(String::as_str) == Some("__claimprobe") {
        let port: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
        // Optional: set SO_REUSEADDR first, and hold the socket open for N ms. A reuse
        // option lets the claim sit alongside an existing specific-address bind, so holding
        // it is the only way to observe which socket the kernel actually delivers to.
        let reuse = args.get(3).map(String::as_str) == Some("reuse");
        let hold_ms: u64 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(0);
        let connected_peer = args.get(5).and_then(|s| s.parse().ok());
        match claimprobe_opts(port, reuse, hold_ms, connected_peer) {
            Ok(a) => println!("claimed {a}"),
            Err(e) => {
                eprintln!("claimprobe: {e}");
                exit(1);
            }
        }
        return;
    }
    // Hidden test helper: like __bindprobe, but listens and serves one connection — the
    // difference between "the handover produced a socket" and "the socket works".
    if args.get(1).map(String::as_str) == Some("__serveprobe") {
        let port: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
        let family = args.get(3).map(String::as_str).unwrap_or("v4");
        match serveprobe(port, family) {
            Ok(addr) => println!("served {addr}"),
            Err(e) => {
                eprintln!("serveprobe: {e}");
                exit(1);
            }
        }
        return;
    }
    // Hidden test helper: connect a UDP socket to <dest> and print the SOURCE the kernel
    // ended up using — which is what a peer (and any pf rule) sees as this sandbox's
    // identity. UDP because `connect` on a datagram socket only fixes the peer and picks a
    // source; it sends nothing, so the destination need not exist or answer.
    if args.get(1).map(String::as_str) == Some("__connectprobe") {
        let dest = args.get(2).map(String::as_str).unwrap_or("127.0.0.1");
        let family = args.get(3).map(String::as_str).unwrap_or("v4");
        // `sendto` is the other way a datagram leaves a socket that never called
        // `connect` — the common one, in fact, for DNS clients and gossip protocols.
        let mode = args.get(4).map(String::as_str).unwrap_or("connect");
        // Optional destination port. A datagram pinned via `IP_PKTINFO` leaves the socket
        // UNBOUND — the source is chosen per message — so `getsockname` no longer shows it
        // and only a receiver can. Pointing the probe at one is how that gets measured.
        let port: u16 = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(53);
        match connectprobe(dest, family, mode, port) {
            Ok(src) => println!("source {src}"),
            Err(e) => {
                eprintln!("connectprobe: {e}");
                exit(1);
            }
        }
        return;
    }
    if let Err(e) = real_main() {
        eprintln!("dsbx: {e:#}");
        exit(1);
    }
}

/// Bind a wildcard of the requested family and report the address the kernel recorded.
///
/// `v6only` is built by hand rather than with `TcpListener`: the std API gives no way to
/// set `IPV6_V6ONLY` before the bind, and that flag is precisely what decides which
/// address the interposer may substitute.
fn bindprobe(port: u16, family: &str) -> Result<std::net::SocketAddr> {
    Ok(bind_listener(port, family)?.local_addr()?)
}

/// Bind, **listen, and actually serve one connection**, then report the address served on.
///
/// Binding proves the handover happened; it does not prove the descriptor works. Under
/// handover the process is given a socket dsbx bound, in dsbx's family — an app that asked
/// for `[::]` gets an `AF_INET` one — and a socket that binds but cannot `listen`/`accept`
/// would be a silent outage rather than a refusal. So this echoes a byte to a real client.
fn serveprobe(port: u16, family: &str) -> Result<std::net::SocketAddr> {
    use std::io::{Read, Write};
    let l = bind_listener(port, family)?;
    let addr = l.local_addr()?;
    println!("listening {addr}");
    // Unbuffered handshake so the test can connect only once we are genuinely accepting.
    std::io::stdout().flush().ok();
    let (mut c, _) = l.accept().context("accept on the handed-over socket")?;
    let mut b = [0u8; 4];
    c.read_exact(&mut b).context("read from the client")?;
    c.write_all(&b).context("echo back to the client")?;
    Ok(addr)
}

/// Connect with `connectx` leaving the source endpoint unset — an ordinary app's usage — and
/// send one datagram, so a receiver can observe which source the sandbox actually used.
fn connectxprobe(dest: &str, port: u16) -> Result<()> {
    use std::net::Ipv4Addr;
    let to: Ipv4Addr = dest.parse().context("parsing the destination")?;
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if fd < 0 {
            bail!("socket: {}", std::io::Error::last_os_error());
        }
        let dst = sockaddr_v4(to, port);
        // sae_srcaddr deliberately NULL: this is the case the interposer must fill in.
        let ep = libc::sa_endpoints_t {
            sae_srcif: 0,
            sae_srcaddr: std::ptr::null(),
            sae_srcaddrlen: 0,
            sae_dstaddr: &dst as *const libc::sockaddr_in as *const libc::sockaddr,
            sae_dstaddrlen: std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        };
        if libc::connectx(
            fd,
            &ep,
            libc::SAE_ASSOCID_ANY,
            0,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        ) != 0
        {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            bail!("connectx: {e}");
        }
        let msg = b"x";
        let n = libc::send(fd, msg.as_ptr() as *const libc::c_void, 1, 0);
        libc::close(fd);
        if n < 0 {
            bail!("send: {}", std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Send a datagram carrying our OWN `IP_PKTINFO` source selection — an attempt to forge.
///
/// The interposer attaches its pin only when the caller supplies no control data, because
/// merging into an arbitrary control buffer needs allocation it does not have. So a caller
/// that brings its own cmsg is left alone by design, and this probe is what makes the
/// consequence visible instead of assumed: whatever source reaches the receiver is what a
/// workload can put on the wire without cooperating.
fn forgeprobe(port: u16, src: &str, dest: &str) -> Result<()> {
    use std::net::Ipv4Addr;
    let forged: Ipv4Addr = src.parse().context("parsing the forged source")?;
    let to: Ipv4Addr = dest.parse().context("parsing the destination")?;
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if fd < 0 {
            bail!("socket: {}", std::io::Error::last_os_error());
        }
        let dst = sockaddr_v4(to, port);
        // in_pktinfo { u32 ifindex; in_addr spec_dst; in_addr addr } — 12 bytes.
        let mut cbuf = [0u8; 24]; // CMSG_LEN(12) on Darwin
        let hdr = cbuf.as_mut_ptr() as *mut libc::cmsghdr;
        (*hdr).cmsg_len = 24;
        (*hdr).cmsg_level = libc::IPPROTO_IP;
        (*hdr).cmsg_type = 26; // IP_PKTINFO
        let data = cbuf.as_mut_ptr().add(12);
        std::ptr::write_bytes(data, 0, 12);
        let octets = forged.octets();
        std::ptr::copy_nonoverlapping(octets.as_ptr(), data.add(4), 4); // ipi_spec_dst
        let payload = b"forged";
        let iov = libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = &dst as *const libc::sockaddr_in as *mut libc::c_void;
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        msg.msg_iov = &iov as *const libc::iovec as *mut libc::iovec;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = 24;
        let n = libc::sendmsg(fd, &msg, 0);
        libc::close(fd);
        if n < 0 {
            bail!("sendmsg: {}", std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Exercise the ways a workload can abuse the socket handover, and report where the socket
/// ended up.
///
/// The handover is a convenience — the enforcement is the profile's blanket bind deny — so
/// every one of these must end either refused or on the sandbox's own address. A wildcard
/// would mean the workload had taken the port on every address, including its neighbours'.
///
/// * `options` — set socket options *before* binding. They are lost (the handed-over socket
///   was created by dsbx), which is a documented cost; it must not break the bind.
/// * `double` — bind the same declared port twice.
/// * `corrupt` — rewrite `DSBX_LISTEN_FDS` before binding. The interposer reads it with
///   `getenv` at bind time and a workload owns its own environment, so this is reachable;
///   the answer must be a refusal, never a fallback bind.
/// * `closed` — close the handed-over descriptor, then bind again.
fn handoverprobe(port: u16, case: &str) -> Result<String> {
    use std::net::{Ipv4Addr, SocketAddr, TcpListener};
    let wildcard = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
    match case {
        "udp-sharing" => unsafe {
            use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
            let udp = std::net::UdpSocket::bind(wildcard)?;
            for option in [libc::SO_REUSEADDR, libc::SO_REUSEPORT] {
                let mut value = 1i32;
                let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
                anyhow::ensure!(
                    libc::getsockopt(
                        udp.as_raw_fd(),
                        libc::SOL_SOCKET,
                        option,
                        (&mut value as *mut i32).cast(),
                        &mut len
                    ) == 0
                        && value == 0,
                    "UDP handover retained sharing"
                );
                value = 1;
                let rc = libc::setsockopt(
                    udp.as_raw_fd(),
                    libc::SOL_SOCKET,
                    option,
                    (&value as *const i32).cast(),
                    len,
                );
                anyhow::ensure!(
                    rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM),
                    "UDP sharing was not refused"
                );
            }
            let raw = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            anyhow::ensure!(raw >= 0, "TCP socket");
            let tcp = OwnedFd::from_raw_fd(raw);
            let one = 1i32;
            anyhow::ensure!(
                libc::setsockopt(
                    tcp.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    (&one as *const i32).cast(),
                    4
                ) == 0,
                "TCP reuse was refused"
            );
            Ok("udp-sharing=denied tcp-reuse=allowed".into())
        },
        "udp-reply" => unsafe {
            use std::os::fd::FromRawFd;
            // Let connect pick the ephemeral port: an explicit bind is forbidden.
            let raw = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
            anyhow::ensure!(raw >= 0, "UDP socket");
            let udp = std::net::UdpSocket::from_raw_fd(raw);
            udp.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
            udp.connect((Ipv4Addr::LOCALHOST, port))?;
            udp.send(b"echo")?;
            let mut buf = [0; 4];
            anyhow::ensure!(
                udp.recv(&mut buf)? == 4 && &buf == b"echo",
                "UDP reply was lost"
            );
            Ok("udp-reply=echo".into())
        },
        "flags" => unsafe {
            use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
            let raw = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            if raw < 0 {
                bail!("socket: {}", std::io::Error::last_os_error());
            }
            let fd = OwnedFd::from_raw_fd(raw);
            libc::fcntl(raw, libc::F_SETFL, libc::O_NONBLOCK);
            libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
            let sa = sockaddr_v4(Ipv4Addr::UNSPECIFIED, port);
            if libc::bind(
                raw,
                &sa as *const _ as *const libc::sockaddr,
                std::mem::size_of_val(&sa) as libc::socklen_t,
            ) != 0
            {
                bail!("bind: {}", std::io::Error::last_os_error());
            }
            if libc::fcntl(raw, libc::F_GETFL) & libc::O_NONBLOCK == 0
                || libc::fcntl(raw, libc::F_GETFD) & libc::FD_CLOEXEC == 0
            {
                bail!("socket handover lost nonblocking or close-on-exec flags");
            }
            if libc::listen(fd.as_raw_fd(), 1) != 0 {
                bail!("listen: {}", std::io::Error::last_os_error());
            }
            let accepted = libc::accept(raw, std::ptr::null_mut(), std::ptr::null_mut());
            if accepted >= 0 {
                libc::close(accepted);
                bail!("unexpected connection to flags probe");
            }
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::WouldBlock {
                bail!("nonblocking accept: {e}");
            }
            Ok("nonblocking=true close_on_exec=true accept=WouldBlock".into())
        },
        "options" => unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            let big: libc::c_int = 4 * 1024 * 1024;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &big as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let sa = sockaddr_v4(Ipv4Addr::UNSPECIFIED, port);
            if libc::bind(
                fd,
                &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            ) != 0
            {
                let e = std::io::Error::last_os_error();
                libc::close(fd);
                bail!("bind: {e}");
            }
            let mut got: libc::sockaddr_in = std::mem::zeroed();
            let mut gl = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            libc::getsockname(fd, &mut got as *mut _ as *mut libc::sockaddr, &mut gl);
            libc::close(fd);
            Ok(format!(
                "{}:{}",
                Ipv4Addr::from(u32::from_be(got.sin_addr.s_addr)),
                u16::from_be(got.sin_port)
            ))
        },
        "double" => {
            let a = TcpListener::bind(wildcard).context("first bind")?;
            let b = TcpListener::bind(wildcard).context("second bind")?;
            let (x, y) = (a.local_addr()?, b.local_addr()?);
            if x != y {
                bail!("the two binds disagree: {x} vs {y}");
            }
            Ok(x.to_string())
        }
        "corrupt" => {
            // A workload owns its environment; the interposer must not trust it into a
            // fallback. Garbage here has to end in a refusal, not a wildcard bind.
            std::env::set_var("DSBX_LISTEN_FDS", "99999:s:4242,garbage");
            Ok(TcpListener::bind(wildcard)
                .context("bind after corrupting DSBX_LISTEN_FDS")?
                .local_addr()?
                .to_string())
        }
        "closed" => {
            let first = TcpListener::bind(wildcard).context("first bind")?;
            drop(first); // releases the handed-over socket, and with it the reservation
            Ok(TcpListener::bind(wildcard)
                .context("rebind after closing the handed-over socket")?
                .local_addr()?
                .to_string())
        }
        other => bail!("unknown case {other:?}"),
    }
}

/// Try to take `port` on the wildcard **without calling `bind`**, using `connectx`'s source
/// endpoint, and report the local address that results.
///
/// `connectx` is `network-outbound` as far as Seatbelt is concerned, so a `network-bind` deny
/// does not touch it. What does stop it is an ordinary bind already holding the port: the
/// claim then fails with `EADDRINUSE`. That is the property the pre-bind relies on, and this
/// probe exists to keep it honest.
fn claimprobe_opts(
    port: u16,
    reuse: bool,
    hold_ms: u64,
    connected_peer: Option<u16>,
) -> Result<String> {
    use std::net::Ipv4Addr;
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if fd < 0 {
            bail!("socket: {}", std::io::Error::last_os_error());
        }
        if reuse {
            let one: libc::c_int = 1;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                &one as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let src = sockaddr_v4(
            if connected_peer.is_some() {
                Ipv4Addr::LOCALHOST
            } else {
                Ipv4Addr::UNSPECIFIED
            },
            port,
        );
        // Any destination will do; the source endpoint is the whole point.
        let dst = sockaddr_v4(Ipv4Addr::LOCALHOST, connected_peer.unwrap_or(9));
        let ep = libc::sa_endpoints_t {
            sae_srcif: 0,
            sae_srcaddr: &src as *const libc::sockaddr_in as *const libc::sockaddr,
            sae_srcaddrlen: std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            sae_dstaddr: &dst as *const libc::sockaddr_in as *const libc::sockaddr,
            sae_dstaddrlen: std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        };
        let rc = libc::connectx(
            fd,
            &ep,
            libc::SAE_ASSOCID_ANY,
            0,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            bail!("connectx: {e}");
        }
        let mut got: libc::sockaddr_in = std::mem::zeroed();
        let mut gl = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let ok = libc::getsockname(fd, &mut got as *mut _ as *mut libc::sockaddr, &mut gl) == 0;
        if hold_ms > 0 {
            // Shed the peer, so a connected socket doesn't filter out everyone else, then
            // keep the claim alive while the caller sends the traffic it is trying to steal.
            if connected_peer.is_none() {
                let mut un: libc::sockaddr_in = std::mem::zeroed();
                un.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
                un.sin_family = libc::AF_UNSPEC as u8;
                libc::connect(
                    fd,
                    &un as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                );
            }
            println!("claim-held {}", u16::from_be(got.sin_port));
            use std::io::Write as _;
            std::io::stdout().flush().ok();
            // Taking the port is only half the attack — the question that matters is whether
            // anything is DELIVERED to it. Report that explicitly.
            let mut tv = libc::timeval {
                tv_sec: (hold_ms / 1000) as libc::time_t,
                tv_usec: ((hold_ms % 1000) * 1000) as libc::suseconds_t,
            };
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &mut tv as *mut libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
            let mut buf = [0u8; 64];
            let n = libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0);
            if n > 0 {
                println!(
                    "claim-received {}",
                    String::from_utf8_lossy(&buf[..n as usize])
                );
            } else {
                println!(
                    "claim-received-nothing ({})",
                    std::io::Error::last_os_error()
                );
            }
        }
        libc::close(fd);
        if !ok {
            bail!("getsockname: {}", std::io::Error::last_os_error());
        }
        Ok(format!(
            "{}:{}",
            Ipv4Addr::from(u32::from_be(got.sin_addr.s_addr)),
            u16::from_be(got.sin_port)
        ))
    }
}

fn sockaddr_v4(ip: std::net::Ipv4Addr, port: u16) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
        sin_family: libc::AF_INET as u8,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        },
        sin_zero: [0; 8],
    }
}

/// Bind a listener of the requested family and hand it back, so a caller can either report
/// the address (`bindprobe`) or actually serve on it (`serveprobe`). The distinction matters
/// under socket handover: the descriptor the process ends up with was bound by dsbx, in
/// whatever family dsbx chose, which need not be the one the process asked for.
fn bind_listener(port: u16, family: &str) -> Result<std::net::TcpListener> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
    match family {
        "v4" => Ok(TcpListener::bind(SocketAddr::from((
            Ipv4Addr::UNSPECIFIED,
            port,
        )))?),
        "v6" => Ok(TcpListener::bind(SocketAddr::from((
            Ipv6Addr::UNSPECIFIED,
            port,
        )))?),
        "v6only" => unsafe {
            use std::os::fd::FromRawFd;
            let fd = libc::socket(libc::AF_INET6, libc::SOCK_STREAM, 0);
            if fd < 0 {
                anyhow::bail!("socket: {}", std::io::Error::last_os_error());
            }
            let on: libc::c_int = 1;
            if libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_V6ONLY,
                &on as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) != 0
            {
                anyhow::bail!("IPV6_V6ONLY: {}", std::io::Error::last_os_error());
            }
            // Through libc's `bind`, so the interposer sees it exactly as an app's would be.
            let sa = libc::sockaddr_in6 {
                sin6_len: std::mem::size_of::<libc::sockaddr_in6>() as u8,
                sin6_family: libc::AF_INET6 as u8,
                sin6_port: port.to_be(),
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr { s6_addr: [0; 16] },
                sin6_scope_id: 0,
            };
            if libc::bind(
                fd,
                &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            ) != 0
            {
                let e = std::io::Error::last_os_error();
                libc::close(fd);
                anyhow::bail!("bind: {e}");
            }
            // `TcpListener::bind` (the branches above) listens for you; `from_raw_fd` does
            // not, so this hand-built socket has to. Without it the descriptor binds and
            // reports an address while refusing every connection — which looks exactly like
            // a broken handover and is not one.
            if libc::listen(fd, 128) != 0 {
                let e = std::io::Error::last_os_error();
                libc::close(fd);
                anyhow::bail!("listen: {e}");
            }
            Ok(TcpListener::from_raw_fd(fd))
        },
        // An EXPLICIT address — the case the wildcard rewrite deliberately leaves alone, and
        // therefore the one that shows whether the listening address is actually enforced.
        // A sandbox naming a co-located neighbour's address goes down this path.
        other => match other.parse::<Ipv4Addr>() {
            Ok(a) => Ok(TcpListener::bind(SocketAddr::from((a, port)))?),
            Err(_) => anyhow::bail!("unknown family {other:?} (v4|v6|v6only|<ipv4>)"),
        },
    }
}

/// Connect a datagram socket to `dest` and report the source address the kernel settled on.
fn connectprobe(dest: &str, family: &str, mode: &str, port: u16) -> Result<std::net::SocketAddr> {
    use std::net::UdpSocket;
    // Start raw: a managed process cannot bind, even to port zero.
    unsafe {
        let (af, addr) = if family == "v4" {
            (libc::AF_INET, format!("{dest}:{port}"))
        } else if family == "v6" {
            (libc::AF_INET6, format!("[{dest}]:{port}"))
        } else {
            anyhow::bail!("unknown address family: {family}");
        };
        let fd = libc::socket(af, libc::SOCK_DGRAM, 0);
        if fd < 0 {
            anyhow::bail!("socket: {}", std::io::Error::last_os_error());
        }
        let peer: std::net::SocketAddr = addr.parse().context("parsing the probe destination")?;
        let (sa, len) = sockaddr_of(&peer);
        let rc = match mode {
            "connect" => libc::connect(fd, sa.as_ptr() as *const libc::sockaddr, len),
            "sendto" => {
                let b = [0u8; 1];
                libc::sendto(
                    fd,
                    b.as_ptr() as *const libc::c_void,
                    1,
                    0,
                    sa.as_ptr() as *const libc::sockaddr,
                    len,
                );
                // Deliberately not checked. What this probe reports is the SOURCE the
                // socket ended up with, and the pin happens before the datagram moves —
                // so on a machine with no overlay route the send fails with
                // EADDRNOTAVAIL while the thing under test already happened. Treating
                // that as an error would make the probe untestable anywhere the overlay
                // isn't actually up.
                0
            }
            "sendto-twice" | "sendmsg-twice" => {
                let b = [0u8; 1];
                for _ in 0..2 {
                    let n = if mode == "sendto-twice" {
                        libc::sendto(fd, b.as_ptr().cast(), 1, 0, sa.as_ptr().cast(), len)
                    } else {
                        let mut iov = libc::iovec {
                            iov_base: b.as_ptr() as *mut libc::c_void,
                            iov_len: b.len(),
                        };
                        let mut msg: libc::msghdr = std::mem::zeroed();
                        msg.msg_name = sa.as_ptr() as *mut libc::c_void;
                        msg.msg_namelen = len;
                        msg.msg_iov = &mut iov;
                        msg.msg_iovlen = 1;
                        libc::sendmsg(fd, &msg, 0)
                    };
                    if n < 0 {
                        let e = std::io::Error::last_os_error();
                        libc::close(fd);
                        bail!("{mode}: {e}");
                    }
                }
                0
            }
            other => {
                libc::close(fd);
                anyhow::bail!("unknown mode {other:?} (connect|sendto)")
            }
        };
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            anyhow::bail!("{mode}: {e}");
        }
        use std::os::fd::FromRawFd;
        let s = UdpSocket::from_raw_fd(fd);
        Ok(s.local_addr()?)
    }
}

/// A `SocketAddr` as raw bytes plus its length, for the libc calls above.
fn sockaddr_of(a: &std::net::SocketAddr) -> ([u8; 28], libc::socklen_t) {
    let mut buf = [0u8; 28];
    match a {
        std::net::SocketAddr::V4(v4) => {
            let sa = libc::sockaddr_in {
                sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
                sin_family: libc::AF_INET as u8,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            let n = std::mem::size_of::<libc::sockaddr_in>();
            unsafe {
                std::ptr::copy_nonoverlapping(&sa as *const _ as *const u8, buf.as_mut_ptr(), n)
            };
            (buf, n as libc::socklen_t)
        }
        std::net::SocketAddr::V6(v6) => {
            let sa = libc::sockaddr_in6 {
                sin6_len: std::mem::size_of::<libc::sockaddr_in6>() as u8,
                sin6_family: libc::AF_INET6 as u8,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: 0,
            };
            let n = std::mem::size_of::<libc::sockaddr_in6>();
            unsafe {
                std::ptr::copy_nonoverlapping(&sa as *const _ as *const u8, buf.as_mut_ptr(), n)
            };
            (buf, n as libc::socklen_t)
        }
    }
}

fn real_main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Run {
            policy,
            bundle,
            oci,
            detach,
            id,
            allow_ro,
            allow_rw,
        } => {
            let mut pol = resolve_source(policy, bundle, oci)?;
            // The allowed set comes ONLY from here. The policy file can't express it
            // (serde(skip)), which is what stops an image widening its own sandbox.
            pol.isolation.allow_ro = allow_ro;
            pol.isolation.allow_rw = allow_rw;
            let pol = pol;
            warn_if_not_root(&pol);
            if detach {
                let id = resolve_id(id)?;
                daemon::run_detached(&pol, &id, false).context("starting detached sandbox")?;
                println!("{id}");
                return Ok(());
            }
            let pid = spawn::spawn(&pol).context("spawning child")?;
            let out = monitor::supervise(pid, &pol.limits, false, None);
            eprintln!(
                "[dsbx] summary pid={pid} exit={} cpu={:.3}s tree_cpu={:.3}s peak_rss={} peak_footprint={}",
                out.code,
                out.cpu_user_s + out.cpu_sys_s,
                out.tree_cpu_s,
                human(out.peak_rss),
                human(out.peak_footprint),
            );
            exit(out.code);
        }
        Cmd::Create {
            policy,
            bundle,
            oci,
            id,
        } => {
            let pol = resolve_source(policy, bundle, oci)?;
            warn_if_not_root(&pol);
            let id = resolve_id(id)?;
            daemon::run_detached(&pol, &id, true).context("creating sandbox")?;
            println!("{id}");
            Ok(())
        }
        Cmd::Start { id } => cmd_start(&id),
        Cmd::Exec { id, command } => cmd_exec(&id, &command),
        Cmd::State { id, json } => cmd_state(&id, json),
        Cmd::List { json } => cmd_list(json),
        Cmd::Events { id, interval } => cmd_events(&id, interval),
        Cmd::Ps { id } => cmd_ps(&id),
        Cmd::Stats { id } => cmd_stats(&id),
        Cmd::Logs { id, stderr } => cmd_logs(&id, stderr),
        Cmd::Update { id, memory, cpu } => cmd_update(&id, memory, cpu),
        Cmd::Pause { id } => cmd_pause_resume(&id, true),
        Cmd::Resume { id } => cmd_pause_resume(&id, false),
        Cmd::Kill { id, signal } => cmd_kill(&id, &signal),
        Cmd::Delete { id, force } => cmd_delete(&id, force),
        Cmd::Profile { policy } => {
            let pol = load_policy(&policy)?;
            let path = std::path::Path::new(&pol.command);
            println!("{}", sandbox::build_profile(&pol.isolation, path));
            Ok(())
        }
        Cmd::Spec { oci } => {
            print!(
                "{}",
                if oci {
                    OCI_SPEC_TEMPLATE
                } else {
                    SPEC_TEMPLATE
                }
            );
            Ok(())
        }
        Cmd::Features => {
            print!("{FEATURES}");
            Ok(())
        }
        Cmd::ExecHelper {
            policy_json,
            command,
        } => {
            // The allowed set must be re-attached, or `confined` evaluates false and this runs
            // UNCONFINED. Prefer the supervisor's in-memory hand-off: it cannot be edited or
            // deleted the way the on-disk copy can. Fall back to the sidecar only when there is no
            // supervisor to ask (that path fails closed if it is missing or malformed).
            let mut pol: Policy = match std::env::var(ALLOWED_SET_VAR) {
                Ok(allowed) => {
                    let text =
                        std::fs::read_to_string(&policy_json).context("reading policy.json")?;
                    let mut p: Policy =
                        serde_json::from_str(&text).context("parsing policy.json")?;
                    state::allowed_from_json(&allowed, &mut p.isolation)?;
                    p
                }
                Err(_) => state::load_policy_at(&policy_json).context("reading policy.json")?,
            };
            // Drop it before exec: `exec_in_place` layers the policy env onto THIS process's
            // environment and execs, so anything left here is inherited by the workload. The
            // allowed set is an internal hand-off, not something a sandboxed process should be
            // handed a map of.
            std::env::remove_var(ALLOWED_SET_VAR);
            pol.command = command[0].clone();
            pol.args = command[1..].to_vec();
            spawn::exec_in_place(&pol)?; // never returns on success
            exit(127);
        }
    }
}

fn load_policy(path: &PathBuf) -> Result<Policy> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading policy {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parsing policy {}", path.display()))
}

/// Resolve the policy from exactly one of --policy / --bundle / --oci.
fn resolve_source(
    policy: Option<PathBuf>,
    bundle: Option<PathBuf>,
    oci: Option<PathBuf>,
) -> Result<Policy> {
    match (policy, bundle, oci) {
        (Some(p), None, None) => load_policy(&p),
        (None, Some(b), None) => oci::load_bundle(&b),
        (None, None, Some(c)) => oci::load_config(&c),
        // Default: no source given -> use ./config.json if present.
        (None, None, None) => {
            let cwd_cfg = std::path::Path::new("config.json");
            if cwd_cfg.is_file() {
                oci::load_config(cwd_cfg)
            } else {
                bail!("no source: pass --policy/--bundle/--oci, or run in a dir with config.json")
            }
        }
        _ => bail!("--policy, --bundle, and --oci are mutually exclusive"),
    }
}

/// Pure: a machine-readable view of a sandbox's state (reconciled status, pid).
fn state_to_json(s: &state::State) -> serde_json::Value {
    serde_json::json!({
        "id": s.id,
        "status": s.effective_status(),
        "pid": if s.alive() { s.pid } else { 0 },
        "command": s.command,
        "created_at": s.created_at,
        "exit_code": s.exit_code,
    })
}

/// Pure: a machine-readable resource-usage sample.
fn stats_to_json(
    id: &str,
    processes: usize,
    memory_bytes: u64,
    cpu_seconds: f64,
) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "processes": processes,
        "memory_bytes": memory_bytes,
        "cpu_seconds": cpu_seconds,
    })
}

fn cmd_state(id: &str, json: bool) -> Result<()> {
    let s = state::load(id)?;
    if json {
        println!("{}", state_to_json(&s));
        return Ok(());
    }
    println!("id:       {}", s.id);
    println!("status:   {}", s.effective_status());
    println!("pid:      {}", if s.alive() { s.pid } else { 0 });
    println!("command:  {}", s.command);
    println!(
        "created:  {}s ago",
        state::now().saturating_sub(s.created_at)
    );
    if let Some(code) = s.exit_code {
        println!("exit:     {code}");
    }
    println!("logs:     {}", state::dir(id).display());
    Ok(())
}

fn cmd_list(json: bool) -> Result<()> {
    let all = state::list();
    if json {
        let arr: Vec<_> = all.iter().map(state_to_json).collect();
        println!("{}", serde_json::Value::Array(arr));
        return Ok(());
    }
    if all.is_empty() {
        println!("no sandboxes");
        return Ok(());
    }
    println!("{:<14} {:<9} {:<8} COMMAND", "ID", "STATUS", "PID");
    for s in all {
        let pid = if s.alive() { s.pid } else { 0 };
        println!(
            "{:<14} {:<9} {:<8} {}",
            s.id,
            s.effective_status(),
            pid,
            s.command
        );
    }
    Ok(())
}

/// Stream JSON usage samples until the sandbox exits.
fn cmd_events(id: &str, interval: u64) -> Result<()> {
    use std::io::Write;
    let secs = interval.max(1);
    loop {
        let s = state::load(id)?;
        if !s.alive() {
            break;
        }
        let (footprint, cpu_ns, npids) = sys::group_stats(s.pid);
        if npids == 0 {
            break;
        }
        println!(
            "{}",
            stats_to_json(id, npids, footprint, cpu_ns as f64 / 1e9)
        );
        let _ = std::io::stdout().flush();
        std::thread::sleep(std::time::Duration::from_secs(secs));
    }
    Ok(())
}

fn cmd_ps(id: &str) -> Result<()> {
    let s = state::load(id)?;
    if !s.alive() {
        bail!("sandbox {id} is not running");
    }
    let pids = sys::group_pids(s.pid);
    println!("{:<8} COMMAND", "PID");
    for p in pids {
        let cmd = sys::proc_path(p).unwrap_or_else(|| "?".to_string());
        println!("{p:<8} {cmd}");
    }
    Ok(())
}

fn cmd_stats(id: &str) -> Result<()> {
    let s = state::load(id)?;
    if !s.alive() {
        bail!("sandbox {id} is not running");
    }
    // Sample CPU twice to derive an instantaneous percentage.
    let (_, cpu0, _) = sys::group_stats(s.pid);
    let t0 = std::time::Instant::now();
    std::thread::sleep(std::time::Duration::from_millis(300));
    let (footprint, cpu1, npids) = sys::group_stats(s.pid);
    let wall = t0.elapsed().as_nanos() as f64;
    let pct = if wall > 0.0 {
        (cpu1.saturating_sub(cpu0) as f64) / wall * 100.0
    } else {
        0.0
    };
    println!("id:         {id}");
    println!("processes:  {npids}");
    println!("memory:     {} (phys_footprint)", human(footprint));
    println!(
        "cpu:        {:.1}% of one core (instant), {:.3}s total",
        pct,
        cpu1 as f64 / 1e9
    );
    Ok(())
}

fn cmd_logs(id: &str, stderr: bool) -> Result<()> {
    state::load(id)?; // validate it exists
    let name = if stderr { "stderr.log" } else { "stdout.log" };
    let path = state::dir(id).join(name);
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    print!("{text}");
    Ok(())
}

fn resolve_id(id: Option<String>) -> Result<String> {
    match id {
        Some(i) if state::valid_id(&i) => Ok(i),
        Some(i) => bail!("invalid sandbox id: {i}"),
        None => Ok(state::gen_id()),
    }
}

fn cmd_start(id: &str) -> Result<()> {
    let mut s = state::load(id)?;
    if s.effective_status() != "created" {
        bail!(
            "sandbox {id} is not in the created state (status: {})",
            s.effective_status()
        );
    }
    if s.supervisor_pid <= 0 || unsafe { libc::kill(s.supervisor_pid, libc::SIGUSR2) } != 0 {
        bail!("could not start {id} (supervisor gone?)");
    }
    s.status = "running".to_string();
    state::save(&s)?;
    Ok(())
}

/// Run a command under the sandbox's saved policy (same SBPL profile, UID drop,
/// rlimits), foreground. NOTE: on macOS the exec'd process is independently
/// confined but NOT joined to the sandbox's process group (cross-session setpgid
/// is disallowed), so it isn't lifecycle-coupled the way a group-joined exec is.
fn cmd_exec(id: &str, command: &[String]) -> Result<()> {
    let s = state::load(id)?;
    if !s.alive() {
        bail!("sandbox {id} is not running");
    }
    // Preferred: ask the supervisor to spawn into the sandbox's process group
    // (joined exec — lifecycle-coupled). Falls back to an independent confined
    // process if the control socket isn't available.
    let sock = state::dir(id).join("control.sock");
    if sock.exists() {
        let code = control::exec_via_socket(&sock, command).context("joined exec")?;
        exit(code);
    }
    let mut pol = state::load_policy(id)?;
    pol.command = command[0].clone();
    pol.args = command[1..].to_vec();
    let pid = spawn::spawn(&pol).context("exec spawn")?;
    let mut status = 0;
    loop {
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc == pid {
            break;
        }
        if rc < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            bail!("waitpid: {}", std::io::Error::last_os_error());
        }
    }
    let code = if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        -1
    };
    exit(code);
}

fn cmd_update(id: &str, memory: Option<u64>, cpu: Option<u32>) -> Result<()> {
    let s = state::load(id)?;
    if !s.alive() {
        bail!("sandbox {id} is not running");
    }
    if memory.is_none() && cpu.is_none() {
        bail!("nothing to update: pass --memory and/or --cpu");
    }
    let mut pol = state::load_policy(id)?;
    if let Some(m) = memory {
        pol.limits.memory_bytes = (m > 0).then_some(m);
    }
    if let Some(c) = cpu {
        pol.limits.cpu_percent = (c > 0).then_some(c);
    }
    // The supervisor reloads policy.json (mtime poll) and applies it live.
    state::save_policy(id, &pol)?;
    Ok(())
}

fn cmd_pause_resume(id: &str, pause: bool) -> Result<()> {
    let mut s = state::load(id)?;
    if !s.alive() {
        bail!("sandbox {id} is not running");
    }
    if s.supervisor_pid <= 0 {
        bail!("sandbox {id} has no supervisor (foreground run cannot be paused)");
    }
    if pause && s.effective_status() == "stopped" {
        bail!("sandbox {id} is already paused");
    }
    if !pause && s.effective_status() != "stopped" {
        bail!("sandbox {id} is not paused");
    }
    // Signal the supervisor to freeze/thaw the group (and gate its throttle).
    let sig = if pause { libc::SIGUSR1 } else { libc::SIGUSR2 };
    if unsafe { libc::kill(s.supervisor_pid, sig) } != 0 {
        bail!("signal supervisor: {}", std::io::Error::last_os_error());
    }
    s.status = if pause { "stopped" } else { "running" }.to_string();
    state::save(&s)?;
    Ok(())
}

fn cmd_kill(id: &str, signal: &str) -> Result<()> {
    let s = state::load(id)?;
    if !s.alive() {
        bail!("sandbox {id} is not running");
    }
    let sig = parse_signal(signal)?;
    // Negative pid -> signal the whole process group (child is group leader).
    if unsafe { libc::kill(-s.pid, sig) } != 0 {
        bail!("kill {id}: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

fn cmd_delete(id: &str, force: bool) -> Result<()> {
    let s = state::load(id)?;
    if s.alive() && !force {
        bail!("sandbox {id} is still running; kill it first or use --force");
    }
    if s.alive() && force && unsafe { libc::kill(-s.pid, libc::SIGKILL) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ESRCH) {
            return Err(e).context("killing sandbox process group");
        }
    }
    // Keep the record on timeout: success permits a caller to reuse both the id and
    // its process identity. Even an exited child can still have a supervisor winding down.
    state::await_supervisor_exit(s.supervisor_pid, std::time::Duration::from_secs(2))?;
    state::remove(id)
}

/// Parse a signal name (with or without SIG prefix) or number.
fn parse_signal(s: &str) -> Result<i32> {
    if let Ok(n) = s.parse::<i32>() {
        return Ok(n);
    }
    let name = s.strip_prefix("SIG").unwrap_or(s).to_uppercase();
    Ok(match name.as_str() {
        "TERM" => libc::SIGTERM,
        "KILL" => libc::SIGKILL,
        "INT" => libc::SIGINT,
        "HUP" => libc::SIGHUP,
        "STOP" => libc::SIGSTOP,
        "CONT" => libc::SIGCONT,
        "QUIT" => libc::SIGQUIT,
        "USR1" => libc::SIGUSR1,
        "USR2" => libc::SIGUSR2,
        other => bail!("unknown signal: {other}"),
    })
}

/// Human-readable byte count (KiB/MiB/GiB).
fn human(bytes: u64) -> String {
    const U: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes}{}", U[i])
    } else {
        format!("{v:.1}{}", U[i])
    }
}

fn warn_if_not_root(pol: &Policy) {
    let needs_root = pol.isolation.uid.is_some()
        || pol.isolation.gid.is_some()
        || pol.isolation.chroot.is_some();
    if needs_root && unsafe { libc::geteuid() } != 0 {
        eprintln!("[dsbx] warning: uid/gid/chroot set but not running as root; setup will fail");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_parsing() {
        assert_eq!(parse_signal("TERM").unwrap(), libc::SIGTERM);
        assert_eq!(parse_signal("SIGKILL").unwrap(), libc::SIGKILL);
        assert_eq!(parse_signal("cont").unwrap(), libc::SIGCONT);
        assert_eq!(parse_signal("9").unwrap(), 9);
        assert!(parse_signal("BOGUS").is_err());
    }

    #[test]
    fn human_bytes() {
        assert_eq!(human(0), "0B");
        assert_eq!(human(512), "512B");
        assert_eq!(human(1024), "1.0KiB");
        assert_eq!(human(1024 * 1024), "1.0MiB");
        assert_eq!(human(3 * 1024 * 1024 * 1024), "3.0GiB");
    }

    #[test]
    fn resolve_id_cases() {
        assert!(resolve_id(None).is_ok()); // generates one
        assert_eq!(resolve_id(Some("ok-1.2".into())).unwrap(), "ok-1.2");
        assert!(resolve_id(Some("bad/id".into())).is_err());
    }

    #[test]
    fn resolve_source_validation() {
        // none provided -> error; more than one -> error (before any file read).
        assert!(resolve_source(None, None, None).is_err());
        assert!(resolve_source(Some("a".into()), Some("b".into()), None).is_err());
        assert!(resolve_source(Some("a".into()), None, Some("c".into())).is_err());
    }

    #[test]
    fn oci_spec_template_is_valid_and_maps() {
        // `dsbx spec --oci` must emit a config.json our importer accepts.
        let tmp = std::env::temp_dir().join(format!("dsbx-spec-oci-{}.json", std::process::id()));
        std::fs::write(&tmp, OCI_SPEC_TEMPLATE).unwrap();
        let pol = oci::load_config(&tmp).unwrap();
        assert_eq!(pol.command, "/bin/echo");
        assert_eq!(pol.limits.memory_bytes, Some(536870912));
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn state_json_reports_effective_status() {
        let s = state::State {
            id: "x".into(),
            status: "running".into(),
            pid: i32::MAX, // dead -> reconciled to exited, pid 0
            supervisor_pid: 0,
            command: "/bin/echo".into(),
            created_at: 7,
            exited_at: None,
            exit_code: Some(0),
        };
        let v = state_to_json(&s);
        assert_eq!(v["status"], "exited");
        assert_eq!(v["pid"], 0);
        assert_eq!(v["command"], "/bin/echo");
        assert_eq!(v["created_at"], 7);
    }

    #[test]
    fn stats_json_has_fields() {
        let v = stats_to_json("abc", 3, 1024, 1.5);
        assert_eq!(v["id"], "abc");
        assert_eq!(v["processes"], 3);
        assert_eq!(v["memory_bytes"], 1024);
        assert_eq!(v["cpu_seconds"], 1.5);
    }

    #[test]
    fn parse_signal_unknown_and_prefix() {
        assert_eq!(parse_signal("SIGUSR1").unwrap(), libc::SIGUSR1);
        assert_eq!(parse_signal("usr2").unwrap(), libc::SIGUSR2);
        assert_eq!(parse_signal("15").unwrap(), 15);
        assert!(parse_signal("NOTASIGNAL").is_err());
    }
}
