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
  formats:    native TOML policy; best-effort OCI bundle import (--bundle/--oci)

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
    // Hidden test helper: bind 0.0.0.0:<port> and print the address actually bound.
    // Used by tests/interpose.rs to prove the bind interposer redirected the wildcard
    // to $DSBX_BIND_IP. Handled before clap so it never appears in the CLI surface.
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("__bindprobe") {
        let port: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
        match std::net::TcpListener::bind(("0.0.0.0", port)) {
            Ok(l) => println!("bound {}", l.local_addr().unwrap()),
            Err(e) => {
                eprintln!("bindprobe: {e}");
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
    if s.alive() && force {
        unsafe { libc::kill(-s.pid, libc::SIGKILL) };
        // Don't return while the sandbox is still winding down: `delete` is destructive, and
        // a caller that reuses the id immediately (a restart) would otherwise race the
        // departing supervisor for this id's state directory and control socket. Bounded —
        // `state::update_owned` is what keeps a timeout harmless rather than corrupting.
        state::await_supervisor_exit(s.supervisor_pid, std::time::Duration::from_secs(2));
    }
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
