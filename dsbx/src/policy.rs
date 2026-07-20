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
    /// Since host writes are deny-by-default, the sandbox can't write to the host
    /// /tmp or another sandbox's temp — they can't see/collide on temp files.
    #[serde(default)]
    pub private_tmp: bool,
    /// Allow outbound network. Default: denied.
    #[serde(default)]
    pub allow_network: bool,
    /// Allow outbound network only on these TCP ports (e.g. [443]). When set and
    /// `allow_network` is false, network is denied except these ports (+ DNS).
    #[serde(default)]
    pub network_ports: Vec<u16>,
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
