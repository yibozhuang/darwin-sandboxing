// SPDX-License-Identifier: MIT

//! Control socket for joined `exec`.
//!
//! `dsbx exec` can't put a process into the sandbox's process group from the CLI
//! (cross-session setpgid is disallowed). So the detached supervisor listens on
//! `$state_dir/control.sock`; the CLI connects, passes argv + its stdio fds
//! (SCM_RIGHTS), and the supervisor forks an exec process that JOINS the sandbox
//! group (it's in the same session) — so it's lifecycle-coupled with the sandbox.
//!
//! Fork-safety: the supervisor is multithreaded, so its fork-child does only
//! async-safe work (setpgid + dup2) then execs `dsbx __exec-helper`, which —
//! single-threaded — applies the sandbox/uid/rlimits (see spawn::exec_in_place).

use anyhow::{bail, Context, Result};
use std::io::{Read, Write};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;

/// Supervisor side: serve exec requests until the socket is removed. Runs in a
/// dedicated thread; `leader` holds the *current* sandbox group (it changes when
/// an auto-restart re-spawns the child), `policy_json` the saved policy, `dsbx_exe`
/// this binary (for the helper re-exec).
pub fn serve(
    sock_path: PathBuf,
    leader: Arc<AtomicI32>,
    policy_json: PathBuf,
    allowed_json: String,
    dsbx_exe: PathBuf,
) {
    let _ = std::fs::remove_file(&sock_path);
    // Keep the enclosing state dir owner-only: this socket exec's argv joined to the sandbox
    // group with caller-supplied fds, so reaching it is code execution. Directory mode is
    // defense-in-depth; the real gate is the per-connection peer-uid check below.
    if let Some(dir) = sock_path.parent() {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let listener = match UnixListener::bind(&sock_path) {
        Ok(l) => l,
        Err(_) => return,
    };
    for conn in listener.incoming() {
        let mut stream = match conn {
            Ok(s) => s,
            Err(_) => continue,
        };
        // Only honor requests from our own uid. Without this, any local user who can reach
        // the socket could hand us argv + stdio fds to exec inside the sandbox.
        if !peer_is_self(&stream) {
            continue;
        }
        if let Ok((argv, fds)) = recv_request(&mut stream) {
            let code = spawn_joined(
                leader.load(Ordering::SeqCst),
                &policy_json,
                &allowed_json,
                &dsbx_exe,
                &argv,
                fds,
            );
            for fd in fds {
                unsafe { libc::close(fd) };
            }
            let _ = stream.write_all(&code.to_le_bytes());
        }
    }
}

/// True if the connected peer runs as the same uid as this supervisor. Uses `getpeereid`
/// (the credentials the kernel recorded at connect time — unforgeable by the peer). A
/// different uid is refused: the control socket is an exec primitive.
fn peer_is_self(stream: &UnixStream) -> bool {
    let (mut uid, mut gid): (libc::uid_t, libc::gid_t) = (0, 0);
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    rc == 0 && uid == unsafe { libc::getuid() }
}

/// Fork an exec process that joins `leader_pgid`, wires the passed stdio, and
/// execs `dsbx __exec-helper <policy_json> <argv...>`. Returns the exit code.
///
/// `allowed_json` carries the launcher's allowed set from the supervisor's memory into the helper
/// via an explicit envp, so the normal exec path never reads it from disk — nothing on disk can be
/// edited or removed to weaken it. The helper falls back to the sidecar only when this is absent
/// (no supervisor), and fails closed there.
fn spawn_joined(
    leader_pgid: i32,
    policy_json: &Path,
    allowed_json: &str,
    dsbx_exe: &Path,
    argv: &[String],
    fds: [RawFd; 3],
) -> i32 {
    use std::ffi::CString;
    // Pre-build the helper argv before fork (allocation isn't async-safe).
    let mut owned: Vec<CString> = Vec::new();
    owned.push(CString::new(dsbx_exe.to_string_lossy().as_bytes()).unwrap());
    owned.push(CString::new("__exec-helper").unwrap());
    owned.push(CString::new(policy_json.to_string_lossy().as_bytes()).unwrap());
    for a in argv {
        match CString::new(a.as_bytes()) {
            Ok(c) => owned.push(c),
            Err(_) => return 126,
        }
    }
    let mut cargv: Vec<*const libc::c_char> = owned.iter().map(|c| c.as_ptr()).collect();
    cargv.push(std::ptr::null());
    let exe = CString::new(dsbx_exe.to_string_lossy().as_bytes()).unwrap();

    // Explicit envp: this process's environment plus the allowed set. Scoped to the helper, so the
    // supervisor's own environment is never mutated. Built before fork (allocation isn't async-safe).
    //
    // vars_os + raw bytes, NOT vars(): environment values need not be UTF-8 on unix, and
    // `std::env::vars()` PANICS on one that isn't — here that would take down the thread serving
    // the exec socket. It would also silently drop such variables, which plain `execv` passed
    // through untouched.
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let mut envs: Vec<CString> = std::env::vars_os()
        .filter(|(k, _)| k.as_bytes() != crate::ALLOWED_SET_VAR.as_bytes())
        .filter_map(|(k, v)| {
            let mut kv = k.into_vec();
            kv.push(b'=');
            kv.extend_from_slice(v.as_bytes());
            CString::new(kv).ok()
        })
        .collect();
    match CString::new(format!("{}={allowed_json}", crate::ALLOWED_SET_VAR)) {
        Ok(c) => envs.push(c),
        Err(_) => return 126,
    }
    let mut cenvp: Vec<*const libc::c_char> = envs.iter().map(|c| c.as_ptr()).collect();
    cenvp.push(std::ptr::null());

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return -1;
    }
    if pid == 0 {
        // Async-safe only until exec.
        unsafe {
            libc::setpgid(0, leader_pgid);
            libc::dup2(fds[0], 0);
            libc::dup2(fds[1], 1);
            libc::dup2(fds[2], 2);
            libc::execve(exe.as_ptr(), cargv.as_ptr(), cenvp.as_ptr());
            libc::_exit(127);
        }
    }
    let mut status = 0;
    loop {
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc == pid {
            break;
        }
        if rc < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return -1;
        }
    }
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        -1
    }
}

/// CLI side: send argv + our stdio fds to the supervisor and return the exit code.
pub fn exec_via_socket(sock_path: &Path, argv: &[String]) -> Result<i32> {
    let mut stream =
        UnixStream::connect(sock_path).context("connecting to sandbox control socket")?;
    let payload = serde_json::to_vec(argv)?;
    send_with_fds(stream.as_raw_fd(), &payload, &[0, 1, 2])?;
    let mut buf = [0u8; 4];
    stream
        .read_exact(&mut buf)
        .context("reading exec exit code")?;
    Ok(i32::from_le_bytes(buf))
}

fn recv_request(stream: &mut UnixStream) -> Result<(Vec<String>, [RawFd; 3])> {
    let (data, fds) = recv_with_fds(stream.as_raw_fd(), 3)?;
    if fds.len() < 3 {
        for fd in fds {
            unsafe { libc::close(fd) };
        }
        bail!("exec request did not include 3 stdio fds");
    }
    let argv: Vec<String> = serde_json::from_slice(&data).context("parsing exec argv")?;
    Ok((argv, [fds[0], fds[1], fds[2]]))
}

// --- SCM_RIGHTS fd passing over a connected Unix socket ---

fn send_with_fds(sock: RawFd, data: &[u8], fds: &[RawFd]) -> Result<()> {
    let fds_bytes = std::mem::size_of_val(fds);
    let mut cmsg_buf = vec![0u8; unsafe { libc::CMSG_SPACE(fds_bytes as u32) } as usize];
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut _,
        iov_len: data.len(),
    };
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr() as *mut _;
        msg.msg_controllen = cmsg_buf.len() as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(fds_bytes as u32) as _;
        std::ptr::copy_nonoverlapping(fds.as_ptr() as *const u8, libc::CMSG_DATA(cmsg), fds_bytes);
        if libc::sendmsg(sock, &msg, 0) < 0 {
            bail!("sendmsg: {}", std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn recv_with_fds(sock: RawFd, max_fds: usize) -> Result<(Vec<u8>, Vec<RawFd>)> {
    let mut buf = vec![0u8; 65536];
    let cmsg_cap = unsafe { libc::CMSG_SPACE((max_fds * std::mem::size_of::<RawFd>()) as u32) };
    let mut cmsg_buf = vec![0u8; cmsg_cap as usize];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut _,
        iov_len: buf.len(),
    };
    let mut fds = Vec::new();
    let n = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr() as *mut _;
        msg.msg_controllen = cmsg_buf.len() as _;
        let n = libc::recvmsg(sock, &mut msg, 0);
        if n < 0 {
            bail!("recvmsg: {}", std::io::Error::last_os_error());
        }
        // Walk the control messages for SCM_RIGHTS fds.
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let hdr = libc::CMSG_LEN(0) as usize;
                let payload = (*cmsg).cmsg_len as usize - hdr;
                let count = payload / std::mem::size_of::<RawFd>();
                let data = libc::CMSG_DATA(cmsg);
                for i in 0..count {
                    let mut fd: RawFd = 0;
                    std::ptr::copy_nonoverlapping(
                        data.add(i * std::mem::size_of::<RawFd>()),
                        &mut fd as *mut RawFd as *mut u8,
                        std::mem::size_of::<RawFd>(),
                    );
                    fds.push(fd);
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
        n
    };
    buf.truncate(n as usize);
    Ok((buf, fds))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_is_self_accepts_our_own_uid() {
        // A socketpair's peer is this same process, so it runs as our uid — the request must
        // be honored. (The reject path needs a peer of a different uid, which can't be set up
        // without privileges; getpeereid reading our own uid here is what the gate relies on.)
        let (a, _b) = UnixStream::pair().expect("socketpair");
        assert!(
            peer_is_self(&a),
            "a same-uid peer (our own socketpair end) must be accepted"
        );
    }
}
