//! Fork the target and configure it before exec: rlimits, QoS tier, chroot,
//! sandbox profile, then privilege drop. Order matters and is documented inline.
//!
//! Fork-safety: we build every CString and the SBPL profile *before* fork, and
//! the supervisor stays single-threaded until after spawn returns (the monitor
//! thread starts later). The only post-fork work is syscall-shaped.

use crate::policy::Policy;
use crate::{sandbox, sys};
use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::path::{Path, PathBuf};

pub fn spawn(policy: &Policy) -> Result<i32> {
    let exec_path = resolve_command(&policy.command, policy.isolation.chroot.as_deref())?;
    let profile = sandbox::build_profile(&policy.isolation, &exec_path);

    // Pre-build everything fork-unsafe.
    let c_profile = CString::new(profile.clone())?;
    let c_exec = CString::new(exec_path.to_string_lossy().as_bytes())?;
    let mut argv_owned: Vec<CString> = Vec::with_capacity(policy.args.len() + 1);
    argv_owned.push(c_exec.clone());
    for a in &policy.args {
        argv_owned.push(CString::new(a.as_bytes())?);
    }
    let mut argv: Vec<*const libc::c_char> = argv_owned.iter().map(|s| s.as_ptr()).collect();
    argv.push(std::ptr::null());

    let c_chroot = match &policy.isolation.chroot {
        Some(p) => Some(CString::new(p.to_string_lossy().as_bytes())?),
        None => None,
    };
    let c_cwd = match &policy.cwd {
        Some(p) => Some(CString::new(p.to_string_lossy().as_bytes())?),
        None => None,
    };

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        bail!("fork: {}", std::io::Error::last_os_error());
    }
    if pid == 0 {
        // ---- child ----
        // Any failure here must _exit; returning would unwind into the parent's
        // logic running on a forked copy.
        unsafe {
            child_setup(policy, &c_profile, &c_chroot, &c_cwd);
            libc::execvp(c_exec.as_ptr(), argv.as_ptr());
            // execvp only returns on failure.
            libc::_exit(127);
        }
    }
    Ok(pid)
}

/// All post-fork, pre-exec configuration. On any error: write to stderr and
/// _exit(126) so the parent's waitpid sees a non-zero status.
unsafe fn child_setup(
    policy: &Policy,
    profile: &CString,
    chroot: &Option<CString>,
    cwd: &Option<CString>,
) {
    macro_rules! die {
        ($($arg:tt)*) => {{
            let msg = format!($($arg)*);
            libc::write(2, msg.as_ptr() as *const _, msg.len());
            libc::_exit(126);
        }};
    }

    // 1. Hard, kernel-enforced limits.
    let l = &policy.limits;
    if let Some(secs) = l.cpu_seconds {
        set_rlimit(libc::RLIMIT_CPU, secs).unwrap_or_else(|e| die!("rlimit cpu: {e}\n"));
    }
    if let Some(n) = l.max_open_files {
        set_rlimit(libc::RLIMIT_NOFILE, n).unwrap_or_else(|e| die!("rlimit nofile: {e}\n"));
    }
    if let Some(b) = l.max_stack_bytes {
        set_rlimit(libc::RLIMIT_STACK, b).unwrap_or_else(|e| die!("rlimit stack: {e}\n"));
    }

    // 2. Background QoS tier (throttled CPU + I/O), while we still can set it.
    if l.background {
        let rc = libc::setpriority(sys::PRIO_DARWIN_PROCESS, 0, sys::PRIO_DARWIN_BG);
        if rc != 0 {
            die!("setpriority bg: {}\n", std::io::Error::last_os_error());
        }
    }

    // 3. chroot (needs root). After chroot, profile paths are relative to it.
    if let Some(root) = chroot {
        if libc::chroot(root.as_ptr()) != 0 {
            die!("chroot: {}\n", std::io::Error::last_os_error());
        }
        if libc::chdir(b"/\0".as_ptr() as *const _) != 0 {
            die!("chdir /: {}\n", std::io::Error::last_os_error());
        }
    }

    // 4. Apply the sandbox while still root (sandbox_init needs no privilege but
    //    must precede the privilege drop so a constrained process can't reshape it).
    if let Err(e) = sandbox::apply(profile.to_str().unwrap_or("")) {
        die!("{e}\n");
    }

    // 5. Drop privileges: gid before uid (else we'd lose the right to setgid).
    if let Some(gid) = policy.isolation.gid {
        if libc::setgid(gid) != 0 {
            die!("setgid: {}\n", std::io::Error::last_os_error());
        }
    }
    if let Some(uid) = policy.isolation.uid {
        if libc::setuid(uid) != 0 {
            die!("setuid: {}\n", std::io::Error::last_os_error());
        }
    }

    // 6. Working directory (inside the chroot/sandbox view).
    if let Some(dir) = cwd {
        if libc::chdir(dir.as_ptr()) != 0 {
            die!("chdir: {}\n", std::io::Error::last_os_error());
        }
    }
}

unsafe fn set_rlimit(resource: libc::c_int, value: u64) -> std::io::Result<()> {
    let lim = libc::rlimit {
        rlim_cur: value as libc::rlim_t,
        rlim_max: value as libc::rlim_t,
    };
    if libc::setrlimit(resource, &lim) != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Resolve the command to an absolute path. With chroot the path must already be
/// absolute (interpreted inside the new root); otherwise search PATH.
fn resolve_command(command: &str, chroot: Option<&Path>) -> Result<PathBuf> {
    let p = Path::new(command);
    if p.is_absolute() {
        return Ok(p.to_path_buf());
    }
    if chroot.is_some() {
        bail!("with chroot, `command` must be an absolute path inside the chroot");
    }
    if command.contains('/') {
        return Ok(std::fs::canonicalize(p).with_context(|| format!("resolving {command}"))?);
    }
    let path_var = std::env::var("PATH").unwrap_or_default();
    for dir in path_var.split(':') {
        let cand = Path::new(dir).join(command);
        if cand.is_file() {
            return Ok(cand);
        }
    }
    bail!("command not found in PATH: {command}");
}
