//! Fork the target and configure it before exec: rlimits, QoS tier, chroot,
//! sandbox profile, then privilege drop. Order matters and is documented inline.
//!
//! Fork-safety: we build every CString and the SBPL profile *before* fork, and
//! the supervisor stays single-threaded until after spawn returns (the monitor
//! thread starts later). The only post-fork work is syscall-shaped.

use crate::policy::{Isolation, Policy};
use crate::{sandbox, sys};
use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

/// If `private_tmp` is set, create a fresh temp dir, point $TMPDIR at it, and add
/// it to the writable paths. Host /tmp stays write-denied (deny-by-default), so
/// the sandbox gets an isolated, non-colliding temp.
fn with_private_tmp(iso: &Isolation) -> Isolation {
    let mut iso = iso.clone();
    if iso.private_tmp {
        if let Ok(dir) = make_private_tmp_dir() {
            std::env::set_var("TMPDIR", &dir);
            iso.allow_write.push(dir);
        }
    }
    iso
}

/// Create a fresh private temp dir with exclusive, non-following semantics (mkdtemp-style).
///
/// The old form did `create_dir_all` on the guessable `dsbx-tmp-<pid>-<n>`, which *follows*
/// a symlink pre-planted at that path — the sandbox's writes (this dir is added to
/// `allow_write`) would then land wherever the symlink pointed. `DirBuilder::create` (not
/// `create_dir_all`) fails with `AlreadyExists` if the final component exists at all —
/// symlink included — so a squatted path is rejected rather than followed; we retry with a
/// fresh, less predictable name. Mode `0700` keeps it owner-only.
fn make_private_tmp_dir() -> std::io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    static N: AtomicU32 = AtomicU32::new(0);
    let base = std::env::temp_dir();
    for _ in 0..64 {
        let n = N.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let dir = base.join(format!("dsbx-tmp-{}-{n}-{nanos}", std::process::id()));
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not create a unique private tmp dir",
    ))
}

/// The gid to drop to. A uid given without an explicit gid defaults the gid to the uid's
/// value: dropping the user but keeping gid 0 (root's group) is a *partial* drop — the
/// process runs as "nobody" yet still holds group-wheel, i.e. group-write to root/wheel-owned
/// files. So the group must come off with the user. An explicit gid always wins; a bare gid
/// (no uid) is honored as given; neither set means no group change at all.
fn effective_gid(uid: Option<libc::gid_t>, gid: Option<libc::gid_t>) -> Option<libc::gid_t> {
    gid.or(uid)
}

pub fn spawn(policy: &Policy) -> Result<i32> {
    let exec_path = resolve_command(&policy.command, policy.isolation.chroot.as_deref())?;
    let iso = with_private_tmp(&policy.isolation);
    let profile = sandbox::build_profile(&iso, &exec_path);

    // Layer extra env vars onto the inherited environment before fork, so the
    // child inherits them through execvp. We're single-threaded here.
    for kv in &policy.env {
        if let Some((k, v)) = kv.split_once('=') {
            std::env::set_var(k, v);
        }
    }
    // If the sandbox requested a per-sandbox bind IP, inject the bind() interposer
    // so its processes bind that IP instead of the wildcard (co-location without
    // port collisions). No-op unless DSBX_BIND_IP is set.
    crate::interpose::maybe_inject(&policy.env);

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
    if pid > 0 {
        // ---- parent ---- Set the child's pgid here too (race-free idiom: both
        // sides call setpgid; whichever wins, the group exists before we signal).
        unsafe { libc::setpgid(pid, pid) };
    }
    if pid == 0 {
        // ---- child ----
        // Any failure here must _exit; returning would unwind into the parent's
        // logic running on a forked copy.
        unsafe {
            child_setup(policy, &c_profile, &c_chroot, &c_cwd, true);
            libc::execvp(c_exec.as_ptr(), argv.as_ptr());
            // execvp only returns on failure.
            libc::_exit(127);
        }
    }
    Ok(pid)
}

/// Apply the sandbox/uid/rlimit setup to the CURRENT (single-threaded) process
/// and exec the target — never returns on success. Used by the `__exec-helper`
/// re-exec for joined `exec`: the supervisor's fork-child has already joined the
/// sandbox group and wired stdio, so we skip the process-group step here.
pub fn exec_in_place(policy: &Policy) -> Result<()> {
    let exec_path = resolve_command(&policy.command, policy.isolation.chroot.as_deref())?;
    let iso = with_private_tmp(&policy.isolation);
    let profile = sandbox::build_profile(&iso, &exec_path);
    for kv in &policy.env {
        if let Some((k, v)) = kv.split_once('=') {
            std::env::set_var(k, v);
        }
    }
    // If the sandbox requested a per-sandbox bind IP, inject the bind() interposer
    // so its processes bind that IP instead of the wildcard (co-location without
    // port collisions). No-op unless DSBX_BIND_IP is set.
    crate::interpose::maybe_inject(&policy.env);
    let c_profile = CString::new(profile)?;
    let c_exec = CString::new(exec_path.to_string_lossy().as_bytes())?;
    let mut argv_owned: Vec<CString> = vec![c_exec.clone()];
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
    unsafe {
        child_setup(policy, &c_profile, &c_chroot, &c_cwd, false);
        libc::execvp(c_exec.as_ptr(), argv.as_ptr());
    }
    bail!(
        "exec {}: {}",
        policy.command,
        std::io::Error::last_os_error()
    );
}

/// All post-fork, pre-exec configuration. On any error: write to stderr and
/// _exit(126) so the parent's waitpid sees a non-zero status.
unsafe fn child_setup(
    policy: &Policy,
    profile: &CString,
    chroot: &Option<CString>,
    cwd: &Option<CString>,
    set_pgroup: bool,
) {
    macro_rules! die {
        ($($arg:tt)*) => {{
            let msg = format!($($arg)*);
            libc::write(2, msg.as_ptr() as *const _, msg.len());
            libc::_exit(126);
        }};
    }

    // 0. New process group, with the child as leader (pgid == child pid). Lets
    //    the supervisor signal the whole tree — throttle, kill, and teardown —
    //    via kill(-pgid, ...), so children aren't orphaned or left unthrottled.
    //    (Skipped for joined `exec`, where the caller already joined the group.)
    if set_pgroup && libc::setpgid(0, 0) != 0 {
        die!("setpgid: {}\n", std::io::Error::last_os_error());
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
    if let Some(n) = l.max_processes {
        set_rlimit(libc::RLIMIT_NPROC, n).unwrap_or_else(|e| die!("rlimit nproc: {e}\n"));
    }
    if let Some(b) = l.max_file_bytes {
        set_rlimit(libc::RLIMIT_FSIZE, b).unwrap_or_else(|e| die!("rlimit fsize: {e}\n"));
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
        if libc::chdir(c"/".as_ptr()) != 0 {
            die!("chdir /: {}\n", std::io::Error::last_os_error());
        }
    }

    // 4. Apply the sandbox while still root (sandbox_init needs no privilege but
    //    must precede the privilege drop so a constrained process can't reshape it).
    if let Err(e) = sandbox::apply(profile.to_str().unwrap_or("")) {
        die!("{e}\n");
    }

    // 5. Drop privileges. Order is critical and must precede setuid (which is
    //    irreversible and would forfeit the privilege to do the rest):
    //      a) setgroups — drop root's supplementary groups, else they leak
    //         (admin/staff/wheel) into the dropped process.
    //      b) setgid — primary group.
    //      c) setuid — last.
    //
    // A uid given without an explicit gid defaults the gid to the uid's value rather than
    // leaving egid at root's group (0) — see [`effective_gid`].
    let target_uid = policy.isolation.uid;
    let target_gid = effective_gid(target_uid, policy.isolation.gid);
    if target_uid.is_some() || target_gid.is_some() {
        // Restrict supplementary groups to just the target gid (or none).
        let groups: Vec<libc::gid_t> = target_gid.map(|g| vec![g]).unwrap_or_default();
        if libc::setgroups(groups.len() as libc::c_int, groups.as_ptr()) != 0 {
            die!("setgroups: {}\n", std::io::Error::last_os_error());
        }
    }
    if let Some(gid) = target_gid {
        if libc::setgid(gid) != 0 {
            die!("setgid: {}\n", std::io::Error::last_os_error());
        }
    }
    if let Some(uid) = target_uid {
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
    if chroot.is_some() {
        // Inside a chroot the path is interpreted against the new root; we can't
        // canonicalize it from out here, so require it absolute and use as-is.
        if !p.is_absolute() {
            bail!("with chroot, `command` must be an absolute path inside the chroot");
        }
        return Ok(p.to_path_buf());
    }
    // Canonicalize so the exec target matches the sandbox profile's exec literal
    // (macOS routes /tmp, /var, etc. through /private).
    if p.is_absolute() || command.contains('/') {
        return std::fs::canonicalize(p).with_context(|| format!("resolving {command}"));
    }
    let path_var = std::env::var("PATH").unwrap_or_default();
    for dir in path_var.split(':') {
        let cand = Path::new(dir).join(command);
        if cand.is_file() {
            return Ok(std::fs::canonicalize(&cand).unwrap_or(cand));
        }
    }
    bail!("command not found in PATH: {command}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_absolute_existing_is_canonicalized() {
        let p = resolve_command("/bin/echo", None).unwrap();
        assert!(p.is_absolute());
        assert_eq!(p.file_name().unwrap(), "echo");
    }

    #[test]
    fn resolve_bare_name_via_path() {
        let p = resolve_command("ls", None).unwrap();
        assert_eq!(p.file_name().unwrap(), "ls");
    }

    #[test]
    fn resolve_missing_is_error() {
        assert!(resolve_command("definitely-not-a-real-binary-xyz", None).is_err());
        assert!(resolve_command("/no/such/path/xyz", None).is_err());
    }

    #[test]
    fn resolve_with_chroot_rules() {
        // Absolute path inside a chroot is taken as-is (no host canonicalization).
        let r = resolve_command("/usr/bin/foo", Some(Path::new("/root"))).unwrap();
        assert_eq!(r, PathBuf::from("/usr/bin/foo"));
        // Relative path with chroot is rejected.
        assert!(resolve_command("rel/bin", Some(Path::new("/root"))).is_err());
    }

    #[test]
    fn effective_gid_defaults_to_uid_so_the_group_is_never_left_at_root() {
        // uid without gid -> drop the group to match the uid, never leave egid at 0 (wheel).
        assert_eq!(effective_gid(Some(501), None), Some(501));
        // An explicit gid always wins.
        assert_eq!(effective_gid(Some(501), Some(20)), Some(20));
        // A bare gid (no uid) is honored as given.
        assert_eq!(effective_gid(None, Some(20)), Some(20));
        // Neither set -> no group change at all.
        assert_eq!(effective_gid(None, None), None);
        // The dangerous case the fix exists for: uid set, gid unset must NOT yield None
        // (which would skip setgid and leave the process group-wheel).
        assert_ne!(effective_gid(Some(65534), None), None);
    }

    #[test]
    fn private_tmp_dir_is_unique_exclusive_and_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let a = make_private_tmp_dir().unwrap();
        let b = make_private_tmp_dir().unwrap();
        assert_ne!(a, b, "each call must produce a distinct dir");
        assert!(a.is_dir() && b.is_dir());
        // 0700: not group/other-accessible.
        let mode = std::fs::metadata(&a).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "private tmp must be owner-only, got {mode:o}");
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }
}
