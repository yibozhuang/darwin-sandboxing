// SPDX-License-Identifier: MIT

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

/// A socket dsbx bound on the sandbox's own address before confining it.
struct PreBound {
    fd: i32,
    port: u16,
    /// `s` for SOCK_STREAM, `d` for SOCK_DGRAM — the process gets whichever matches the
    /// socket it tried to bind.
    tag: char,
}

/// Bind `ports` on `ip` and keep the sockets, so the sandbox never performs the bind itself.
///
/// This is the enforced half of the per-sandbox address. The interposer's rewrite is
/// cooperative — it only redirects a *wildcard*, and an app that names a neighbour's address,
/// or reaches the kernel without the injected dylib, sidesteps it. Binding here instead moves
/// the decision out of the process entirely: it is made before the profile is applied, by
/// code the workload does not run, and the profile then denies the process *every* IP bind
/// (`Isolation::listen_ports`) so the only way to listen is the socket we hand over.
///
/// Both socket types per port, because the port has to be taken in both or the one left over
/// is still free for a neighbour to claim.
///
/// Best-effort per port: a port already held (by a neighbour that got there first, or a host
/// daemon) is skipped rather than fatal, and the sandbox simply has no socket for it. It then
/// fails closed — the profile denies the port, so its own bind returns EPERM.
fn prebind(ip: &str, ports: &[crate::policy::ListenPort]) -> Vec<PreBound> {
    use std::net::{Ipv4Addr, SocketAddrV4};
    let Ok(addr): Result<Ipv4Addr, _> = ip.parse() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in ports {
        // Bind where the socket goes; advertise it under the port the process will ask for.
        // The two are the same unless the launcher had to move this sandbox off a port a
        // neighbour already held, and the process is never aware of the difference.
        let (port, bind_port) = (entry.port(), entry.bind());
        if port == 0 || bind_port == 0 {
            continue;
        }
        for (ty, tag) in [(libc::SOCK_STREAM, 's'), (libc::SOCK_DGRAM, 'd')] {
            let sa = SocketAddrV4::new(addr, bind_port);
            let mut raw: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            raw.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
            raw.sin_family = libc::AF_INET as u8;
            raw.sin_port = sa.port().to_be();
            raw.sin_addr.s_addr = u32::from_ne_bytes(addr.octets());
            unsafe {
                let fd = libc::socket(libc::AF_INET, ty, 0);
                if fd < 0 {
                    continue;
                }
                // Two jobs, and the second is easy to miss when this looks like boilerplate.
                //
                // 1. A listener whose previous connections are still in TIME_WAIT cannot
                //    rebind without it, so a restart would fail on a port it owns.
                // 2. It is what stops a co-located workload **denying this port** to us.
                //    Anything on the machine can hold `0.0.0.0:<port>`, and on BSD a plain
                //    bind of `<addr>:<port>` then loses with EADDRINUSE — which, since a
                //    port we cannot reserve is refused outright, would let one workload
                //    keep every future neighbour off that port for good. With this flag the
                //    specific-address reservation wins regardless (measured, both ways).
                //
                // Removing it as a tidy-up would hand out that denial-of-service silently;
                // `a_wildcard_squatter_cannot_deny_a_sandbox_its_declared_port` fails if
                // anyone does (verified by removing it).
                let one: libc::c_int = 1;
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    &one as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                if libc::bind(
                    fd,
                    &raw as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                ) != 0
                {
                    libc::close(fd);
                    continue;
                }
                // Reuse is needed only while taking this specific address beside a
                // wildcard reservation. Do not hand that capability to a UDP workload:
                // its profile forbids enabling it on sockets it creates for itself too.
                if ty == libc::SOCK_DGRAM {
                    let zero: libc::c_int = 0;
                    if libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_REUSEADDR,
                        &zero as *const libc::c_int as *const libc::c_void,
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    ) != 0
                    {
                        libc::close(fd);
                        continue;
                    }
                }
                // Must survive the exec — this fd IS the grant.
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags >= 0 {
                    libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                }
                out.push(PreBound { fd, port, tag });
            }
        }
    }
    out
}

/// `DSBX_LISTEN_FDS` — what the interposer reads to find the socket for a port.
/// `<port>:<s|d>:<fd>` entries, comma-separated.
fn listen_fds_env(pre: &[PreBound]) -> String {
    pre.iter()
        .map(|p| format!("{}:{}:{}", p.port, p.tag, p.fd))
        .collect::<Vec<_>>()
        .join(",")
}

/// macOS's `SF_RESTRICTED` file flag — what marks a binary as SIP-protected.
const SF_RESTRICTED: u32 = 0x0008_0000;

/// Warn when the command will silently discard the injected dylib.
///
/// macOS strips `DYLD_INSERT_LIBRARIES` before starting a SIP-protected binary — every system
/// binary carries the `restricted` flag, `/bin/sh` and `/usr/bin/curl` among them — and the
/// stripped environment is inherited by everything that binary goes on to exec. So a sandbox
/// entered through one gets no source pinning **for its whole process tree**.
///
/// That matters because of how it fails. The launcher's anti-spoof rules drop traffic that
/// isn't from the sandbox's own address, and a dropped packet produces no error: the workload
/// hangs until it times out, with nothing in any log to explain it. Measured on a real node,
/// and it took several passes to attribute. One line at startup turns that into a diagnosis.
///
/// **A warning, not a refusal.** A workload that never touches the pinned range is perfectly
/// correct this way — a shell that only drives a local unix socket, say — and refusing it
/// would break working configurations to prevent a problem they do not have. The traffic that
/// *would* be wrong is already dropped by the firewall; this only explains why.
fn warn_if_injection_will_be_stripped(exec_path: &Path, env: &[String]) {
    if bind_ip(env).is_none() {
        return; // no per-sandbox address, so nothing depends on the injection
    }
    use std::os::macos::fs::MetadataExt as _;
    let restricted = std::fs::metadata(exec_path)
        .map(|m| m.st_flags() & SF_RESTRICTED != 0)
        .unwrap_or(false);
    if restricted {
        eprintln!(
            "[dsbx] warning: {} is SIP-protected, so macOS will strip DYLD_INSERT_LIBRARIES \
             and the bind/source interposer will NOT load — for this process and everything \
             it execs. Two consequences: traffic to the pinned range leaves under the wrong \
             source address and is dropped by the firewall (a hang, not an error), and with \
             `listen_ports` set the process cannot listen at all, because the handover it \
             would receive needs that interposer. Either run a binary from your own image \
             rather than a system one, or set `listen_mode = \"self\"` so the process binds \
             its own ports.",
            exec_path.display()
        );
    }
}

/// The sandbox's own address, as the launcher declared it in `env`.
fn bind_ip(env: &[String]) -> Option<String> {
    env.iter()
        .find_map(|kv| kv.strip_prefix("DSBX_BIND_IP="))
        .map(str::to_string)
}

/// If `private_tmp` is set, create a fresh temp dir, point $TMPDIR at it, and add
/// it to the allowed set. Host /tmp stays write-denied (deny-by-default), so the
/// sandbox gets an isolated, non-colliding temp.
fn with_private_tmp(iso: &Isolation) -> Isolation {
    let mut iso = iso.clone();
    if iso.private_tmp {
        if let Ok(dir) = make_private_tmp_dir_in(&private_tmp_base(iso.uid.is_some())) {
            // Hand it to the uid the sandbox is about to become. The dir is created 0700 by
            // whoever is launching — root, typically — so without this the sandbox drops
            // privileges and finds its own $TMPDIR unwritable. Almost every workload writes
            // a temp file, so that failure is broad and its cause is not obvious from the
            // error. Chown before the drop, because after `setuid` we could not.
            if let Some(uid) = iso.uid {
                let gid = crate::spawn::effective_gid(Some(uid), iso.gid);
                let _ = std::os::unix::fs::chown(&dir, Some(uid), gid);
            }
            std::env::set_var("TMPDIR", &dir);
            // The runtime owns this dir, so it must be part of what the sandbox may touch.
            // Which bucket depends on the launcher's declared set — checked BEFORE we push,
            // so adding the dir never changes the confined/unconfined determination:
            //   * Unconfined (no set declared): reads are open and writes are authoritative,
            //     so allow_write suffices — and using it avoids switching confinement ON.
            //   * Confined: the dir lives under the sealed /private, so it's read- AND
            //     write-denied unless it's a first-class grant; add it to allow_rw. Each
            //     sandbox gets its OWN unique dir, so this shares nothing between them.
            if iso.allow_ro.is_empty() && iso.allow_rw.is_empty() {
                iso.allow_write.push(dir);
            } else {
                iso.allow_rw.push(dir);
            }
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
/// Base directory for private temp dirs.
///
/// `std::env::temp_dir()` is the caller's *per-user* temp (`/var/folders/…/T`), mode `0700`
/// — so as root it is a directory only root can traverse. A sandbox that drops to its own
/// uid could not reach its own `$TMPDIR` there however the dir itself is owned, and since
/// nearly every workload writes a temp file, that failure is broad and its cause is not
/// obvious from the error. When a uid drop is in play, use a traversable system base.
fn private_tmp_base(dropping_privs: bool) -> PathBuf {
    if dropping_privs && unsafe { libc::geteuid() } == 0 {
        let base = PathBuf::from("/var/db/dsbx/tmp");
        if std::fs::create_dir_all(&base).is_ok() {
            use std::os::unix::fs::PermissionsExt;
            // Search-only for others: they must be able to traverse to their own dir, not
            // list or touch anyone else's. Each sandbox's dir below stays 0700 + its uid.
            let _ = std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o711));
            return base;
        }
    }
    std::env::temp_dir()
}

fn make_private_tmp_dir_in(base: &std::path::Path) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    static N: AtomicU32 = AtomicU32::new(0);
    let base = base.to_path_buf();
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

/// The current uid's `DARWIN_USER_CACHE_DIR` (`/var/folders/<hash>/C/`) via `confstr`,
/// which holds the Metal shader caches. Fixed per-uid and NOT overridable by the
/// environment (verified: setting `$DARWIN_USER_CACHE_DIR` doesn't change the result).
/// `None` if the platform doesn't provide it.
fn darwin_user_cache_dir() -> Option<PathBuf> {
    // _CS_DARWIN_USER_CACHE_DIR — not always surfaced by the `libc` crate; stable ABI value.
    const CS_DARWIN_USER_CACHE_DIR: libc::c_int = 65538;
    let need = unsafe { libc::confstr(CS_DARWIN_USER_CACHE_DIR, std::ptr::null_mut(), 0) };
    if need == 0 {
        return None;
    }
    let mut buf = vec![0u8; need];
    let got = unsafe {
        libc::confstr(
            CS_DARWIN_USER_CACHE_DIR,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
        )
    };
    if got == 0 || got > buf.len() {
        return None;
    }
    let s = std::ffi::CStr::from_bytes_with_nul(&buf[..got])
        .ok()?
        .to_str()
        .ok()?;
    (!s.is_empty()).then(|| PathBuf::from(s))
}

/// Remove the shared Metal shader caches so the next GPU compile starts clean. Called
/// only for GPU workloads (see the call site in [`spawn`] for the full rationale).
/// Best-effort: a missing dir or a permission error must never block the launch.
fn reset_metal_cache() {
    if let Some(cache) = darwin_user_cache_dir() {
        // `com.apple.metal` = compiled-shader cache; `com.apple.metalfe` = compiler
        // frontend cache. A stale entry in EITHER can wedge the compiler, so clear both.
        for sub in ["com.apple.metal", "com.apple.metalfe"] {
            let _ = std::fs::remove_dir_all(cache.join(sub));
        }
    }
}

pub fn spawn(policy: &Policy) -> Result<i32> {
    let exec_path = resolve_command(&policy.command, policy.isolation.chroot.as_deref())?;
    let iso = with_private_tmp(&policy.isolation);
    let profile = sandbox::build_profile(&iso, &exec_path);

    // GPU workloads: reset the Metal shader-compiler cache before launch. Metal
    // delegates compilation to the per-uid `MTLCompilerService`, which runs UNSANDBOXED
    // and owns the cache under DARWIN_USER_CACHE_DIR — so no sandbox rule governs it, and
    // every same-uid sandbox shares one cache. Swapping the workload (e.g. a different binary)
    // makes the next compile hit a stale/incompatible entry and DEADLOCK the compiler
    // (0% CPU hang; "monolithic_metal.pcm: Operation not permitted" in the EPERM variant).
    // Clearing the cache gives each GPU launch a clean compile. Nothing of value is lost:
    // sandbox writes to the cache are denied, so it holds only the previous run's kernels,
    // which are already resident in GPU memory for any still-running peer. Cost is at most
    // one recompile (seconds) at startup. See sandbox.rs GPU notes.
    if iso.allow_gpu {
        reset_metal_cache();
    }

    // Layer extra env vars onto the inherited environment before fork, so the
    // child inherits them through execvp. We're single-threaded here.
    for kv in &policy.env {
        if let Some((k, v)) = kv.split_once('=') {
            std::env::set_var(k, v);
        }
    }
    // Take the sandbox's declared ports on its own address while we still can — before the
    // profile below denies them. The process is handed these sockets and never binds itself.
    // Not under `self`: there the process binds these ports itself, and a reservation on the
    // sandbox's own address would win delivery over its wildcard bind (most-specific match),
    // leaving traffic queued on a socket nobody reads.
    let pre = match (bind_ip(&policy.env), &iso.listen_ports) {
        (Some(ip), Some(ports)) if iso.listen_mode != crate::policy::ListenMode::SelfBind => {
            prebind(&ip, ports)
        }
        _ => Vec::new(),
    };
    if !pre.is_empty() {
        std::env::set_var("DSBX_LISTEN_FDS", listen_fds_env(&pre));
    }
    // If the sandbox requested a per-sandbox bind IP, inject the bind() interposer
    // so its processes bind that IP instead of the wildcard (co-location without
    // port collisions). No-op unless DSBX_BIND_IP is set.
    crate::interpose::maybe_inject(&policy.env);
    warn_if_injection_will_be_stripped(&exec_path, &policy.env);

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
        // Let go of the pre-bound sockets: the child owns them now. Holding a copy would
        // keep the port bound after the sandbox exits, so the next run could not take it.
        for p in &pre {
            unsafe { libc::close(p.fd) };
        }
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
    warn_if_injection_will_be_stripped(&exec_path, &policy.env);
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
    if set_pgroup && libc::setpgid(0, 0) != 0 && libc::getpgrp() != libc::getpid() {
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
        let base = private_tmp_base(false);
        let a = make_private_tmp_dir_in(&base).unwrap();
        let b = make_private_tmp_dir_in(&base).unwrap();
        assert_ne!(a, b, "each call must produce a distinct dir");
        assert!(a.is_dir() && b.is_dir());
        // 0700: not group/other-accessible.
        let mode = std::fs::metadata(&a).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "private tmp must be owner-only, got {mode:o}");
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }

    /// Without a uid drop the per-user temp is right — but a sandbox that becomes another
    /// uid cannot traverse it, since `/var/folders/…/T` is mode 0700. Getting this wrong
    /// costs every workload its `$TMPDIR`, with an error that points nowhere near the cause.
    #[test]
    fn a_privilege_dropping_sandbox_gets_a_traversable_tmp_base() {
        assert_eq!(
            private_tmp_base(false),
            std::env::temp_dir(),
            "no uid drop -> the caller's own temp dir is correct"
        );
        // As root with a uid drop it must move off the per-user temp; unprivileged (the
        // case in CI) there is nothing to drop to, so it correctly stays put.
        let dropping = private_tmp_base(true);
        if unsafe { libc::geteuid() } == 0 {
            assert_eq!(dropping, std::path::Path::new("/var/db/dsbx/tmp"));
        } else {
            assert_eq!(dropping, std::env::temp_dir());
        }
    }

    #[test]
    fn darwin_user_cache_dir_resolves_to_var_folders() {
        // macOS always provides this; it's where the Metal caches live. We only assert
        // the lookup works and looks sane — we deliberately do NOT call reset_metal_cache()
        // in a unit test, since that would wipe the dev machine's shared Metal cache.
        let dir = darwin_user_cache_dir().expect("DARWIN_USER_CACHE_DIR must resolve on macOS");
        let s = dir.to_string_lossy();
        assert!(
            s.contains("/var/folders/") && s.trim_end_matches('/').ends_with("/C"),
            "unexpected cache dir: {s}"
        );
    }
}
