//! Soft resource enforcement for limits stock macOS won't cap for us.
//!
//!   * memory: poll `phys_footprint`; on breach SIGTERM, then SIGKILL after a grace.
//!   * cpu_percent: adaptive duty-cycle throttle (the classic `cpulimit` trick) —
//!     measure usage over a tick, and if it exceeds the ceiling, SIGSTOP just long
//!     enough to pull the running average back down, then SIGCONT.
//!
//! Both are reactive, not hard ceilings — that's the honest limit of public APIs.

use crate::policy::Limits;
use crate::sys;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// Spawn enforcement threads, wait for `pid` to exit, then tear them down.
/// Returns the child's exit status (as from waitpid).
pub fn supervise(pid: i32, limits: &Limits) -> i32 {
    let alive = Arc::new(AtomicBool::new(true));
    let mut handles = Vec::new();

    if let Some(max) = limits.memory_bytes {
        let alive = alive.clone();
        handles.push(thread::spawn(move || memory_guard(pid, max, alive)));
    }
    if let Some(pct) = limits.cpu_percent {
        let alive = alive.clone();
        handles.push(thread::spawn(move || cpu_throttle(pid, pct, alive)));
    }

    let status = wait_for(pid);
    alive.store(false, Ordering::SeqCst);
    for h in handles {
        let _ = h.join();
    }
    status
}

fn wait_for(pid: i32) -> i32 {
    let mut status: libc::c_int = 0;
    loop {
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc == pid {
            if libc::WIFEXITED(status) {
                return libc::WEXITSTATUS(status);
            }
            if libc::WIFSIGNALED(status) {
                return 128 + libc::WTERMSIG(status);
            }
            // stopped/continued (we use SIGSTOP for throttling) — keep waiting.
            continue;
        }
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return -1;
        }
    }
}

fn memory_guard(pid: i32, max: u64, alive: Arc<AtomicBool>) {
    let tick = Duration::from_millis(200);
    while alive.load(Ordering::SeqCst) {
        match sys::rusage_v4(pid) {
            Ok(info) if info.ri_phys_footprint > max => {
                eprintln!(
                    "[dsbx] pid {pid} over memory cap: {} > {} bytes — SIGTERM",
                    info.ri_phys_footprint, max
                );
                unsafe { libc::kill(pid, libc::SIGTERM) };
                // Grace period, then escalate.
                thread::sleep(Duration::from_secs(2));
                if alive.load(Ordering::SeqCst) {
                    eprintln!("[dsbx] pid {pid} still alive — SIGKILL");
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                }
                return;
            }
            Ok(_) => {}
            Err(_) => return, // process gone
        }
        thread::sleep(tick);
    }
}

fn cpu_throttle(pid: i32, pct: u32, alive: Arc<AtomicBool>) {
    let pct = pct.clamp(1, 100) as u128;
    let period = Duration::from_millis(100);
    let mut last = cpu_ns(pid);
    let mut last_t = Instant::now();

    while alive.load(Ordering::SeqCst) {
        thread::sleep(period);
        let now = cpu_ns(pid);
        let now_t = Instant::now();
        let (used, wall) = match (now, now_t.duration_since(last_t)) {
            (Some(c), w) => (c.saturating_sub(last.unwrap_or(0)) as u128, w.as_nanos()),
            (None, _) => return, // gone
        };
        last = now;
        last_t = now_t;

        // Measured share of one core.
        let measured_pct = if wall > 0 { used * 100 / wall } else { 0 };
        if measured_pct > pct {
            // To bring used/(wall+stop) down to pct/100: stop = used*100/pct - wall.
            let target = used.saturating_mul(100) / pct;
            let stop_ns = target.saturating_sub(wall).min(1_000_000_000);
            unsafe { libc::kill(pid, libc::SIGSTOP) };
            thread::sleep(Duration::from_nanos(stop_ns as u64));
            unsafe { libc::kill(pid, libc::SIGCONT) };
        }
    }
    // Never leave the process stopped on teardown.
    unsafe { libc::kill(pid, libc::SIGCONT) };
}

/// Total CPU time (user+system) in nanoseconds, or None if the process is gone.
fn cpu_ns(pid: i32) -> Option<u64> {
    sys::rusage_v4(pid)
        .ok()
        .map(|i| i.ri_user_time + i.ri_system_time)
}
