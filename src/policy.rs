//! Policy schema: what the user declares for a sandboxed process.
//!
//! Loaded from a TOML file. Two concerns, mirroring the two halves of
//! cgroups+namespaces: `isolation` (sandbox view) and `limits` (resources).

use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
pub struct Policy {
    /// Program to run and its arguments.
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Working directory for the child (applied after chroot, if any).
    #[serde(default)]
    pub cwd: Option<PathBuf>,

    #[serde(default)]
    pub isolation: Isolation,
    #[serde(default)]
    pub limits: Limits,
}

/// Isolation = the restricted view the process gets. Enforced by Seatbelt
/// (sandbox_init) plus optional UID drop and chroot. All require root to set up.
#[derive(Debug, Default, Deserialize)]
pub struct Isolation {
    /// Drop to this uid after setup (requires running as root).
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub gid: Option<u32>,
    /// chroot into this directory before exec (requires root).
    #[serde(default)]
    pub chroot: Option<PathBuf>,

    /// Deny-by-default sandbox. These carve specific allowances back in.
    #[serde(default)]
    pub allow_read: Vec<PathBuf>,
    #[serde(default)]
    pub allow_write: Vec<PathBuf>,
    /// Allow outbound network. Default: denied.
    #[serde(default)]
    pub allow_network: bool,
    /// Allow exec of other binaries. Default: denied.
    #[serde(default)]
    pub allow_exec: bool,
}

/// Resource limits. Hard limits use setrlimit; soft limits (memory_bytes,
/// cpu_percent) are enforced by the monitor thread via signals, because stock
/// macOS has no public hard cap for them.
#[derive(Debug, Default, Deserialize)]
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
