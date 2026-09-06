// SPDX-License-Identifier: MIT

//! Detached supervisor: run a sandbox in the background (`run -d`).
//!
//! Double-forks so the supervisor is reparented to launchd and outlives the CLI.
//! The supervisor redirects the child's stdio to log files, spawns it, records
//! `state.json`, then runs the monitor to completion and records the exit. The
//! launching CLI blocks on a readiness pipe just long enough to confirm start.

use crate::policy::Policy;
use crate::state::{self, State};
use crate::{monitor, spawn};
use anyhow::{bail, Context, Result};
use std::path::Path;

/// Launch `pol` as a detached, named sandbox. Returns once it's confirmed up.
/// `start_paused` creates it in the frozen "created" state.
pub fn run_detached(pol: &Policy, id: &str, start_paused: bool) -> Result<()> {
    if state::exists(id) {
        bail!("sandbox already exists: {id} (delete it first)");
    }
    let d = state::dir(id);
    std::fs::create_dir_all(&d).with_context(|| format!("creating {}", d.display()))?;
    // Pin the state root from the current (un-polluted) env before we spawn. `spawn()` layers
    // the policy env onto the supervisor process so the exec'd child inherits it, and a policy
    // may set `HOME`. Since `state::root()` derives from `$HOME` when `DSBX_ROOT` is unset, that
    // would relocate this sandbox's own `state.json` out from under every lifecycle command
    // (`state`/`kill`/`delete`) and any external liveness check — the sandbox then looks gone.
    // Pinning `DSBX_ROOT` here makes the state dir immune to whatever `HOME` the policy sets.
    if std::env::var_os("DSBX_ROOT").is_none() {
        std::env::set_var("DSBX_ROOT", state::root());
    }
    // Persist the policy so `exec` can run further commands under the same rules.
    state::save_policy(id, pol).context("saving policy")?;

    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        bail!("pipe: {}", std::io::Error::last_os_error());
    }
    let (rd, wr) = (fds[0], fds[1]);
    // Close-on-exec, because the supervisor still holds `wr` when it forks and execs the
    // workload — so without this the sandboxed process inherits a pipe into the launching
    // CLI. Harmless in itself (the CLI has read its byte and gone), but nothing the workload
    // has any business holding, and `libc::pipe` leaves the flag clear. Only the exec'd
    // child is affected: this process never execs itself, so both ends stay usable here.
    for fd in [rd, wr] {
        unsafe {
            let f = libc::fcntl(fd, libc::F_GETFD);
            if f >= 0 {
                libc::fcntl(fd, libc::F_SETFD, f | libc::FD_CLOEXEC);
            }
        }
    }

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        bail!("fork: {}", std::io::Error::last_os_error());
    }

    if pid > 0 {
        // ---- launching CLI ----
        unsafe { libc::close(wr) };
        let mut byte = [0u8; 1];
        let n = unsafe { libc::read(rd, byte.as_mut_ptr() as *mut _, 1) };
        unsafe { libc::close(rd) };
        // Reap the intermediate child (it exits immediately after the 2nd fork).
        let mut st = 0;
        unsafe { libc::waitpid(pid, &mut st, 0) };
        if n != 1 || byte[0] != 1 {
            bail!(
                "supervisor failed to start (see {}/stderr.log)",
                d.display()
            );
        }
        return Ok(());
    }

    // ---- intermediate child: detach into a new session, then fork again ----
    unsafe {
        libc::close(rd);
        libc::setsid();
        let pid2 = libc::fork();
        if pid2 != 0 {
            libc::_exit(0); // intermediate exits; grandchild is reparented to launchd
        }
        // ---- grandchild: the supervisor ----
        libc::chdir(c"/".as_ptr());
        supervisor(pol, id, &d, wr, start_paused);
        libc::_exit(0);
    }
}

/// The detached supervisor body (runs in the grandchild). Never returns normally.
unsafe fn supervisor(pol: &Policy, id: &str, d: &Path, wr: i32, start_paused: bool) {
    // Redirect stdio: stdin <- /dev/null, stdout/stderr -> per-sandbox logs, so
    // the spawned child (which inherits these fds) logs to the state dir.
    redirect(libc::O_RDONLY, c"/dev/null".as_ptr(), libc::STDIN_FILENO);
    let out = std::ffi::CString::new(d.join("stdout.log").to_string_lossy().as_bytes()).unwrap();
    let err = std::ffi::CString::new(d.join("stderr.log").to_string_lossy().as_bytes()).unwrap();
    redirect(
        libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND,
        out.as_ptr(),
        libc::STDOUT_FILENO,
    );
    redirect(
        libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND,
        err.as_ptr(),
        libc::STDERR_FILENO,
    );

    // First spawn.
    let mut child_pid = match spawn::spawn(pol) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("dsbx supervisor: spawn failed: {e:#}");
            signal_ready(wr, false);
            return;
        }
    };

    // For `create`, freeze the group immediately (minimize how far it runs before
    // `start`); supervise() also enforces the paused state.
    if start_paused {
        libc::kill(-child_pid, libc::SIGSTOP);
    }

    let st = State {
        id: id.to_string(),
        status: if start_paused { "created" } else { "running" }.to_string(),
        pid: child_pid,
        supervisor_pid: libc::getpid(),
        command: pol.command.clone(),
        created_at: state::now(),
        exited_at: None,
        exit_code: None,
    };
    if let Err(e) = state::save(&st) {
        eprintln!("dsbx supervisor: state save failed: {e:#}");
        signal_ready(wr, false);
        return;
    }

    // Tell the launcher we're up, then supervise to completion.
    signal_ready(wr, true);

    // Serve joined `exec` requests on a control socket (best effort). `leader`
    // tracks the current child so exec still targets it after an auto-restart.
    let sock = d.join("control.sock");
    let leader = std::sync::Arc::new(std::sync::atomic::AtomicI32::new(child_pid));
    if let Ok(exe) = std::env::current_exe() {
        let (sock2, pjson, lead) = (sock.clone(), d.join("policy.json"), leader.clone());
        // Hand the allowed set over from memory. The supervisor is the authority for as long as
        // the sandbox lives, so a joined exec never depends on the on-disk copy still being intact.
        //
        // The fallback is safe rather than lucky: save_policy above already serialized this same
        // data, so failure here is unreachable in practice — and an empty string is not "no
        // restrictions", it fails to parse in the helper, which refuses to exec.
        let allowed = state::allowed_to_json(&pol.isolation).unwrap_or_default();
        std::thread::spawn(move || {
            crate::control::serve(sock2, lead, pjson, allowed, exe);
        });
    }

    // Supervise; on exit, re-spawn per the restart policy (detached runs only).
    let mut restarts = 0u32;
    let outcome = loop {
        let outcome = monitor::supervise(
            child_pid,
            &pol.limits,
            start_paused && restarts == 0,
            Some(d.join("policy.json")),
        );
        if !crate::policy::should_restart(pol.restart.as_deref(), outcome.code, restarts) {
            break outcome;
        }
        restarts += 1;
        eprintln!(
            "[dsbx] {id} exited code={}; restarting (#{restarts}, policy={})",
            outcome.code,
            pol.restart.as_deref().unwrap_or("no")
        );
        std::thread::sleep(std::time::Duration::from_secs(1)); // simple backoff
        match spawn::spawn(pol) {
            Ok(p) => {
                child_pid = p;
                leader.store(p, std::sync::atomic::Ordering::SeqCst);
                state::update_owned(id, |s| {
                    s.status = "running".to_string();
                    s.pid = p;
                    s.exited_at = None;
                    s.exit_code = None;
                });
            }
            Err(e) => {
                eprintln!("dsbx supervisor: restart spawn failed: {e:#}");
                break outcome;
            }
        }
    };
    // Record the exit (reload in case a command mutated status meanwhile) — but only while
    // this id is still OURS. A `delete --force` + `run -d` of the same id hands the name to
    // a new sandbox, and both the record and the control socket below belong to it from
    // that moment: writing either would leave a live sandbox that reads as dead and cannot
    // be `exec`ed into. See `state::update_owned`.
    let ours = state::update_owned(id, |s| {
        s.status = "exited".to_string();
        s.exit_code = Some(outcome.code);
        s.exited_at = Some(state::now());
    });
    if ours {
        let _ = std::fs::remove_file(&sock);
    }
    eprintln!(
        "[dsbx] {id} exited code={} tree_cpu={:.3}s peak_footprint={} restarts={restarts}",
        outcome.code, outcome.tree_cpu_s, outcome.peak_footprint
    );
}

unsafe fn redirect(flags: i32, path: *const libc::c_char, onto: i32) {
    let fd = libc::open(path, flags, 0o644);
    if fd >= 0 {
        libc::dup2(fd, onto);
        if fd != onto {
            libc::close(fd);
        }
    }
}

fn signal_ready(wr: i32, ok: bool) {
    let byte = [u8::from(ok)];
    unsafe {
        libc::write(wr, byte.as_ptr() as *const _, 1);
        libc::close(wr);
    }
}
