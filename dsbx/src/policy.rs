// SPDX-License-Identifier: MIT

//! Policy schema: what the user declares for a sandboxed process.
//!
//! Loaded from a TOML file. Two concerns, mirroring the two halves of
//! cgroups+namespaces: `isolation` (sandbox view) and `limits` (resources).

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    /// Program to run and its arguments.
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Working directory for the child (applied after chroot, if any).
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    /// Extra environment variables ("KEY=value"), layered on the inherited env.
    /// Mainly populated by the OCI import; applied just before exec.
    #[serde(default)]
    pub env: Vec<String>,

    #[serde(default)]
    pub isolation: Isolation,
    #[serde(default)]
    pub limits: Limits,

    /// Auto-restart policy for a detached (`run -d`) sandbox, applied by the
    /// supervisor when the process tree exits: `no` (default), `on-failure[:N]`
    /// (restart on non-zero exit, up to N times), `always`, `unless-stopped`.
    #[serde(default)]
    pub restart: Option<String>,
}

/// Decide whether the supervisor should re-spawn after an exit, given the
/// `restart` policy string, the tree's exit code, and how many restarts so far.
pub fn should_restart(policy: Option<&str>, exit_code: i32, restarts: u32) -> bool {
    match policy.unwrap_or("no").trim() {
        "always" | "unless-stopped" => true,
        p if p.starts_with("on-failure") => {
            if exit_code == 0 {
                return false;
            }
            match p
                .strip_prefix("on-failure")
                .and_then(|r| r.strip_prefix(':'))
            {
                Some(n) => n.parse::<u32>().map(|m| restarts < m).unwrap_or(true),
                None => true,
            }
        }
        _ => false, // "no" or unrecognized
    }
}

/// A port the sandbox may listen on.
///
/// Two numbers that are usually the same: the port the process asks for, and the port its
/// socket is bound to. They come apart when the launcher had to place the socket somewhere
/// other than where callers reach it — a port already held by a co-located neighbour, say.
/// The process is unaffected either way: it asks for the port it expects and is handed a
/// socket.
///
/// Written as a bare number in a policy file (`listen_ports = [8080]`) or, when the two
/// differ, as `{ port = 8080, bind = 20000 }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ListenPort {
    /// Reached and bound on the same port.
    Same(u16),
    /// Reached on `port`, bound on `bind`.
    Mapped { port: u16, bind: u16 },
}

impl ListenPort {
    /// The port the process asks for, and that callers use to reach it.
    pub fn port(&self) -> u16 {
        match self {
            ListenPort::Same(p) => *p,
            ListenPort::Mapped { port, .. } => *port,
        }
    }

    /// The port the socket is actually bound to.
    pub fn bind(&self) -> u16 {
        match self {
            ListenPort::Same(p) => *p,
            ListenPort::Mapped { bind, .. } => *bind,
        }
    }
}

impl From<u16> for ListenPort {
    fn from(p: u16) -> Self {
        ListenPort::Same(p)
    }
}

/// How a sandbox comes by its listening sockets.
///
/// Both forms deny the process every bind it was not granted; they differ in whether it
/// performs one at all.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ListenMode {
    /// dsbx binds each port on the sandbox's own address before applying the profile and
    /// hands the descriptor over; the profile then denies **every** IP bind. The process
    /// never binds, so it cannot choose an address — not its own, and not a neighbour's.
    ///
    /// The default, and the stronger of the two. Its one requirement is that something in
    /// the process actually takes the descriptor, which is what the injected interposer does.
    #[default]
    Handover,
    /// The process binds for itself, and the profile allows **only** the ports listed —
    /// nothing else, on any address.
    ///
    /// For a workload the interposer cannot reach, which under [`Handover`](Self::Handover)
    /// cannot listen at all: macOS strips `DYLD_INSERT_LIBRARIES` from a binary carrying the
    /// `restricted` flag and the stripped environment is inherited by everything it execs, so
    /// nothing in that process tree can receive a handover and its own bind is refused.
    ///
    /// What it costs, stated plainly: the process may bind its port on **any** address,
    /// including the wildcard, because Seatbelt can filter a bind by port but not by address
    /// (its `local ip` host filter takes only `*` or `localhost`, and `localhost` means any
    /// address the machine holds). It therefore cannot take a *neighbour's* port — that is a
    /// different number, and not on its list — but it is reachable on its own port at every
    /// address the machine has. That is only safe where the launcher hands each sandbox a
    /// port no one else on the machine uses, and it is the launcher's job to ensure it.
    ///
    /// dsbx does not pre-bind in this mode: a reservation on the sandbox's own address would
    /// win delivery over the process's own wildcard bind (most-specific match), and the
    /// traffic would arrive at a socket nobody is reading.
    #[serde(rename = "self")]
    SelfBind,
}

/// Isolation = the restricted view the process gets. Enforced by Seatbelt
/// (sandbox_init) plus optional UID drop and chroot. All require root to set up.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Isolation {
    /// Drop to this uid after setup (requires running as root).
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub gid: Option<u32>,
    /// chroot into this directory before exec (requires root).
    #[serde(default)]
    pub chroot: Option<PathBuf>,

    /// Writable paths the policy file asks for. Writes are deny-by-default. This can
    /// only ever **narrow**: a path here is granted only if it also falls inside the
    /// launcher's allowed set ([`allow_rw`](Self::allow_rw)), so an untrusted policy
    /// file cannot widen the sandbox by declaring a path.
    #[serde(default)]
    pub allow_write: Vec<PathBuf>,
    /// Paths to block from reading (e.g. `~/.ssh`). Purely restrictive, so it is
    /// always safe to honour even from an untrusted policy file.
    #[serde(default)]
    pub deny_read: Vec<PathBuf>,
    /// Give the process a private TMPDIR (a fresh dir, writes auto-allowed there).
    ///
    /// Writes are the guarantee: host writes are deny-by-default, so a sandbox cannot write
    /// to the host `/tmp` or to another sandbox's temp, and two of them can never collide on
    /// a temp file.
    ///
    /// **Reading another sandbox's temp is a different question, and the answer depends on
    /// the launcher.** With an allowed set declared (`--allow-ro`/`--allow-rw`) everything
    /// outside it is denied, so it is unreadable — measured. Without one, reads are open by
    /// design and a co-located sandbox running as the same uid can read it, private dir or
    /// not. A per-sandbox `uid` closes it independently, since the directory is `0700` and
    /// owned by that uid. So: private_tmp prevents collision always, and prevents *snooping*
    /// only where the launcher confines reads or drops privileges — do not read it as a
    /// confidentiality boundary on its own.
    #[serde(default)]
    pub private_tmp: bool,
    /// Allow outbound network. Default: denied.
    #[serde(default)]
    pub allow_network: bool,
    /// Allow outbound network only on these TCP ports (e.g. [443]). When set and
    /// `allow_network` is false, network is denied except these ports (+ DNS).
    #[serde(default)]
    pub network_ports: Vec<u16>,
    /// Ports this sandbox may listen on — and, by being present at all, the statement that
    /// the launcher is managing this sandbox's listening.
    ///
    /// * `None` — unmanaged. The process binds for itself, as it always has.
    /// * `Some(ports)` — dsbx binds each port on the sandbox's own address (`DSBX_BIND_IP`)
    ///   *before* the profile is applied and hands the socket to the process, and the
    ///   profile then denies **every** IP bind. `Some([])` is meaningful: listens on
    ///   nothing, binds nothing.
    ///
    /// This is what makes the listening address **enforced** rather than cooperative. The
    /// process never performs a bind, so it cannot choose an address — not its own, and not
    /// a co-located neighbour's. Seatbelt cannot filter a bind by address (its `local ip`
    /// filter takes only `*` or `localhost`, and `localhost` means *any* address the machine
    /// holds — measured), so taking the operation away entirely is the only enforcement
    /// there is.
    ///
    /// Requires `DSBX_BIND_IP` in `env`: with no address of its own there is nothing to
    /// pre-bind to, and the sandbox would be left unable to listen at all.
    ///
    /// Unix sockets are exempt — a bound one is a filesystem object, already confined by
    /// the write rules. Outbound connections remain available, but UDP socket sharing is
    /// denied so a connected claim cannot steal an existing wildcard listener's traffic.
    /// The interposer pins a source with `connectx`/`IP_PKTINFO`, neither of which binds.
    ///
    /// An entry is normally just a port number. It may instead name two: the port callers
    /// reach the sandbox on, and the port its socket is actually bound to. They differ when
    /// the launcher had to move a sandbox off a port a co-located neighbour already held —
    /// the process is still handed a socket when it asks for the port it expects, so nothing
    /// about the workload has to know, while the socket underneath sits somewhere free.
    #[serde(default)]
    pub listen_ports: Option<Vec<ListenPort>>,
    /// How the process comes by those sockets. Ignored when `listen_ports` is `None` — there
    /// is nothing being managed to have a mode.
    #[serde(default)]
    pub listen_mode: ListenMode,
    /// Allow exec of other binaries. Default: denied.
    #[serde(default)]
    pub allow_exec: bool,
    /// Allow GPU access (Metal): opens the GPU/IOSurface IOKit user clients that
    /// Metal needs. Required for any GPU-accelerated workload — without it a
    /// sandboxed process gets "No Metal device available". Default: denied.
    #[serde(default)]
    pub allow_gpu: bool,
    /// Hide other processes: deny inspecting/enumerating any process but self
    /// (proc_pidinfo/proc_listpids). The closest macOS gets to PID-namespace
    /// visibility isolation — `ps`/`top` see nothing, the binary still runs.
    #[serde(default)]
    pub hide_processes: bool,
    /// Strict hardening for self-contained binaries: implies `hide_processes`
    /// AND denies `mach-lookup` (no XPC/system-service access). Tighter isolation;
    /// programs that need system services (most GUI/network frameworks) won't run
    /// under it — those should use the default profile.
    #[serde(default)]
    pub strict: bool,

    /// The runtime's **allowed set**, read-only. Everything outside it (and
    /// [`allow_rw`](Self::allow_rw)) is denied — content *and* existence — on top of
    /// the minimal system roots a dynamically linked binary needs to start.
    ///
    /// **Never deserialized from the policy file** (`serde(skip)`): granting access is
    /// a *permission*, so it may only arrive through the trusted channel — the
    /// `--allow-ro` CLI flag, set by whoever launches the sandbox. This is the whole
    /// security model: the launcher declares what a sandbox may touch, and the policy
    /// file it was handed can only subtract from that.
    #[serde(skip)]
    pub allow_ro: Vec<PathBuf>,
    /// Like [`allow_ro`](Self::allow_ro) but read+write. Also trusted-channel only.
    #[serde(skip)]
    pub allow_rw: Vec<PathBuf>,
}

/// Resource limits. Hard limits use setrlimit; soft limits (memory_bytes,
/// cpu_percent) are enforced by the monitor thread via signals, because stock
/// macOS has no public hard cap for them.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Limits {
    /// Hard cap on CPU seconds (RLIMIT_CPU -> SIGXCPU). Public, kernel-enforced.
    #[serde(default)]
    pub cpu_seconds: Option<u64>,
    /// Max open file descriptors (RLIMIT_NOFILE). Public, kernel-enforced.
    #[serde(default)]
    pub max_open_files: Option<u64>,
    /// Max stack size in bytes (RLIMIT_STACK). Public, kernel-enforced.
    #[serde(default)]
    pub max_stack_bytes: Option<u64>,
    /// Max processes for the user (RLIMIT_NPROC). Coarse — it's per-uid, not
    /// per-tree. The OCI `pids` analog (best-effort on macOS).
    #[serde(default)]
    pub max_processes: Option<u64>,
    /// Max file size in bytes a process may create (RLIMIT_FSIZE).
    #[serde(default)]
    pub max_file_bytes: Option<u64>,

    /// Soft memory ceiling (phys_footprint). Monitored; breach -> SIGTERM/SIGKILL.
    #[serde(default)]
    pub memory_bytes: Option<u64>,
    /// Soft CPU ceiling as percent of one core. Monitored; breach -> SIGSTOP duty cycle.
    #[serde(default)]
    pub cpu_percent: Option<u32>,
    /// Run in the background QoS tier (throttled CPU + I/O). Public via setpriority.
    #[serde(default)]
    pub background: bool,
}

#[cfg(test)]
mod tests {
    use super::should_restart;

    #[test]
    fn restart_policies() {
        // "no" / unset / unknown: never restart
        assert!(!should_restart(None, 1, 0));
        assert!(!should_restart(Some("no"), 1, 0));
        assert!(!should_restart(Some("bogus"), 1, 0));
        // always / unless-stopped: restart regardless of exit code
        assert!(should_restart(Some("always"), 0, 99));
        assert!(should_restart(Some("unless-stopped"), 1, 99));
        // on-failure: only on non-zero, uncapped without :N
        assert!(should_restart(Some("on-failure"), 1, 100));
        assert!(!should_restart(Some("on-failure"), 0, 0));
        // on-failure:N: cap the count
        assert!(should_restart(Some("on-failure:3"), 1, 2));
        assert!(!should_restart(Some("on-failure:3"), 1, 3));
        assert!(!should_restart(Some("on-failure:3"), 0, 0));
    }
}
