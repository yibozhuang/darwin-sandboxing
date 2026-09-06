// SPDX-License-Identifier: MIT

//! Soft resource enforcement + accounting for limits stock macOS won't cap.
//!
//!   * memory: poll `phys_footprint`; on breach SIGTERM, then SIGKILL after a grace.
//!     The same poll always tracks a peak (jetsam-style) footprint for reporting.
//!   * cpu_percent: adaptive duty-cycle throttle (the classic `cpulimit` trick) —
//!     measure usage over a tick, and if it exceeds the ceiling, SIGSTOP just long
//!     enough to pull the running average back down, then SIGCONT.
//!
//! Both caps are reactive, not hard ceilings — the honest limit of public APIs.
//! On exit we report CPU time + peak RSS (via wait4) — a `stats`-like summary.

use crate::policy::Limits;
use dsbx::sys;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// Live, updatable resource caps (read each tick by the enforcement threads, so
/// `dsbx update` can change them at runtime). 0 = no cap.
static MEM_CAP: AtomicU64 = AtomicU64::new(0);
static CPU_PCT: AtomicU32 = AtomicU32::new(0);

/// Signalled when the live CPU cap changes, so the throttle can **park** instead of
/// polling while it has nothing to enforce.
///
/// Why this matters: the throttle runs per sandbox and used to wake every 100ms even with
/// no cap set — 10 wakeups/sec each (plus a pointless `SIGCONT` to the whole group) purely
/// to decide to do nothing. On Apple Silicon idle power is governed by timer wakeups, not
/// CPU%, so dozens of idle sandboxes kept the SoC out of its deep idle states for no
/// benefit. Parked, an uncapped sandbox costs zero wakeups; `update --cpu N` notifies here
/// and throttling engages immediately.
static CPU_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static CPU_WAKE: std::sync::Condvar = std::sync::Condvar::new();

/// Safety net for a parked throttle: bounded so a missed notification can't wedge
/// enforcement forever (notifications come from `set_live_limits`, incl. policy reload).
const IDLE_PARK: Duration = Duration::from_secs(5);

/// Park the calling thread until the CPU cap changes or `timeout` elapses.
fn park_throttle(timeout: Duration) {
    let g = CPU_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = CPU_WAKE.wait_timeout(g, timeout);
}

/// Wake a parked throttle (cap changed, or we're shutting down).
fn wake_throttle() {
    // Take and release the lock so a thread between "checked the cap" and "started
    // waiting" can't miss this notification.
    drop(CPU_LOCK.lock().unwrap_or_else(|e| e.into_inner()));
    CPU_WAKE.notify_all();
}

fn set_live_limits(limits: &Limits) {
    MEM_CAP.store(limits.memory_bytes.unwrap_or(0), Ordering::SeqCst);
    CPU_PCT.store(limits.cpu_percent.unwrap_or(0), Ordering::SeqCst);
    // A parked throttle is waiting on exactly this change (`update --cpu N`, or a policy
    // reload) — without the wake it would idle until IDLE_PARK expires.
    wake_throttle();
}

/// Re-read limits from a persisted policy.json and apply them live.
fn reload_limits(policy_path: &std::path::Path) {
    if let Ok(text) = std::fs::read_to_string(policy_path) {
        if let Ok(pol) = serde_json::from_str::<crate::policy::Policy>(&text) {
            set_live_limits(&pol.limits);
        }
    }
}

/// Process group to forward terminating signals to (the child's pgid == its pid).
static FORWARD_PGID: AtomicI32 = AtomicI32::new(0);

/// Set while the sandbox is paused (SIGUSR1); the throttle must not SIGCONT then.
static PAUSED: AtomicBool = AtomicBool::new(false);

/// SIGUSR1 → pause: stop the whole group and gate the throttle.
extern "C" fn pause_handler(_sig: libc::c_int) {
    PAUSED.store(true, Ordering::SeqCst);
    let pgid = FORWARD_PGID.load(Ordering::SeqCst);
    if pgid > 0 {
        unsafe { libc::kill(-pgid, libc::SIGSTOP) };
    }
}

/// SIGUSR2 → resume: continue the group and re-enable the throttle.
extern "C" fn resume_handler(_sig: libc::c_int) {
    PAUSED.store(false, Ordering::SeqCst);
    let pgid = FORWARD_PGID.load(Ordering::SeqCst);
    if pgid > 0 {
        unsafe { libc::kill(-pgid, libc::SIGCONT) };
    }
}

/// Async-signal-safe handler: relay the received signal to the child's whole
/// group so Ctrl-C / kill tears down the sandboxed tree instead of orphaning it.
/// SIGCONT first, in case the throttle has the group stopped.
extern "C" fn forward_signal(sig: libc::c_int) {
    let pgid = FORWARD_PGID.load(Ordering::SeqCst);
    if pgid > 0 {
        unsafe {
            libc::kill(-pgid, libc::SIGCONT);
            libc::kill(-pgid, sig);
        }
    }
}

fn install_signal_forwarding(pid: i32) {
    FORWARD_PGID.store(pid, Ordering::SeqCst);
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        unsafe {
            libc::signal(
                sig,
                forward_signal as extern "C" fn(libc::c_int) as libc::sighandler_t,
            )
        };
    }
    // pause/resume control (sent by the CLI to the detached supervisor).
    unsafe {
        libc::signal(
            libc::SIGUSR1,
            pause_handler as extern "C" fn(libc::c_int) as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGUSR2,
            resume_handler as extern "C" fn(libc::c_int) as libc::sighandler_t,
        );
    }
}

/// Final resource accounting for a supervised process.
pub struct Outcome {
    pub code: i32,
    pub cpu_user_s: f64,
    pub cpu_sys_s: f64,
    /// Peak resident set size in bytes (from wait4's ru_maxrss).
    pub peak_rss: u64,
    /// Peak phys_footprint in bytes (the metric jetsam/our memory cap use).
    pub peak_footprint: u64,
    /// Total CPU time (seconds) summed across the whole process tree.
    pub tree_cpu_s: f64,
}

/// Spawn enforcement threads, wait for `pid` to exit, then tear them down.
/// `start_paused` begins the sandbox frozen (the `created` state) — the group is
/// stopped and the throttle stands down until a `start`/`resume` (SIGUSR2).
pub fn supervise(
    pid: i32,
    limits: &Limits,
    start_paused: bool,
    reload_path: Option<PathBuf>,
) -> Outcome {
    install_signal_forwarding(pid);
    set_live_limits(limits);
    if start_paused {
        PAUSED.store(true, Ordering::SeqCst);
        unsafe { libc::kill(-pid, libc::SIGSTOP) };
    }
    let alive = Arc::new(AtomicBool::new(true));
    let peak_footprint = Arc::new(AtomicU64::new(0));
    let peak_cpu_ns = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::new();

    // Always-on sampler: peak footprint + tree CPU, enforces the live mem cap,
    // and reloads limits from policy.json (for `update`).
    {
        let alive = alive.clone();
        let peak = peak_footprint.clone();
        let cpu = peak_cpu_ns.clone();
        handles.push(thread::spawn(move || {
            memory_sampler(pid, peak, cpu, alive, reload_path)
        }));
    }
    // Throttle always runs; it no-ops while the live CPU cap is 0/>=100.
    {
        let alive = alive.clone();
        handles.push(thread::spawn(move || cpu_throttle(pid, alive)));
    }

    let (code, cpu_user_s, cpu_sys_s, peak_rss) = wait_for(pid);
    alive.store(false, Ordering::SeqCst);
    // The throttle may be parked waiting for a cap change; without this the join below
    // would stall until IDLE_PARK expires, delaying every sandbox's exit by seconds.
    wake_throttle();
    for h in handles {
        let _ = h.join();
    }

    // Tree CPU from the sampler can slightly trail the final instant; never
    // report less than the leader's own wait4 CPU.
    let tree_cpu_s = (peak_cpu_ns.load(Ordering::SeqCst) as f64 / 1e9).max(cpu_user_s + cpu_sys_s);

    Outcome {
        code,
        cpu_user_s,
        cpu_sys_s,
        peak_rss,
        peak_footprint: peak_footprint.load(Ordering::SeqCst),
        tree_cpu_s,
    }
}

/// Reap `pid` via wait4 so we capture its CPU time and peak RSS.
/// Returns (exit_code, user_secs, sys_secs, peak_rss_bytes).
fn wait_for(pid: i32) -> (i32, f64, f64, u64) {
    let mut status: libc::c_int = 0;
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    loop {
        let rc = unsafe { libc::wait4(pid, &mut status, 0, &mut ru) };
        if rc == pid {
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                let code = if libc::WIFEXITED(status) {
                    libc::WEXITSTATUS(status)
                } else {
                    128 + libc::WTERMSIG(status)
                };
                let user = tv_secs(ru.ru_utime);
                let sys = tv_secs(ru.ru_stime);
                // On macOS ru_maxrss is in bytes (BSD), unlike Linux (KiB).
                let peak_rss = ru.ru_maxrss.max(0) as u64;
                return (code, user, sys, peak_rss);
            }
            // stopped/continued (we SIGSTOP for throttling) — keep waiting.
            continue;
        }
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return (-1, 0.0, 0.0, 0);
        }
    }
}

fn tv_secs(tv: libc::timeval) -> f64 {
    tv.tv_sec as f64 + tv.tv_usec as f64 / 1_000_000.0
}

/// Monotonically raise an atomic to `val` if larger.
fn store_max(slot: &AtomicU64, val: u64) {
    let mut cur = slot.load(Ordering::Relaxed);
    while val > cur {
        match slot.compare_exchange_weak(cur, val, Ordering::SeqCst, Ordering::Relaxed) {
            Ok(_) => break,
            Err(c) => cur = c,
        }
    }
}

/// Poll footprint summed over the whole process group: always update the peak;
/// enforce `cap` when present. Summing the tree means a forking workload can't
/// evade the cap by allocating in children.
fn memory_sampler(
    pid: i32,
    peak: Arc<AtomicU64>,
    peak_cpu: Arc<AtomicU64>,
    alive: Arc<AtomicBool>,
    reload_path: Option<PathBuf>,
) {
    let mut last_mtime = reload_path
        .as_ref()
        .and_then(|p| std::fs::metadata(p).ok()?.modified().ok());
    let mut last_reload_check = Instant::now();
    while alive.load(Ordering::SeqCst) {
        // ~1s cadence: reload limits from policy.json if it changed (`update`). Driven by
        // elapsed time, not a tick count, because the sleep below is now variable.
        if last_reload_check.elapsed() >= Duration::from_secs(1) {
            last_reload_check = Instant::now();
            if let Some(ref p) = reload_path {
                if let Ok(m) = std::fs::metadata(p).and_then(|md| md.modified()) {
                    if Some(m) != last_mtime {
                        last_mtime = Some(m);
                        reload_limits(p);
                    }
                }
            }
        }

        let (fp, cpu_ns, npids) = sys::group_stats(pid);
        if npids == 0 {
            return; // tree gone
        }

        store_max(&peak, fp);
        store_max(&peak_cpu, cpu_ns); // group CPU is cumulative; max == latest

        let cap = MEM_CAP.load(Ordering::SeqCst);
        if cap > 0 && fp > cap {
            eprintln!("[dsbx] group {pid} over memory cap: {fp} > {cap} bytes — SIGTERM");
            unsafe { libc::kill(-pid, libc::SIGTERM) };
            thread::sleep(Duration::from_secs(2));
            if alive.load(Ordering::SeqCst) {
                eprintln!("[dsbx] group {pid} still alive — SIGKILL");
                unsafe { libc::kill(-pid, libc::SIGKILL) };
            }
            return;
        }

        thread::sleep(sampler_interval(cap, fp));
    }
}

/// How long to sleep before the next memory sample, given the cap and current footprint.
///
/// The cap is reactive (macOS has no hard memory cap), so responsiveness only matters as
/// the footprint approaches it: near the limit we keep the original 100ms so enforcement
/// is as prompt as before, and back off when there's headroom. An *uncapped* sandbox is
/// only sampled for the peak-usage summary, so 1s is plenty — that's the common case, and
/// it removes ~10 wakeups/sec per sandbox, which is what actually costs power on Apple
/// Silicon (timer wakeups keep the SoC out of deep idle).
fn sampler_interval(cap: u64, footprint: u64) -> Duration {
    if cap == 0 {
        return Duration::from_secs(1); // peak tracking only
    }
    match footprint as f64 / cap as f64 {
        r if r > 0.75 => Duration::from_millis(100), // close to the cap: unchanged
        r if r > 0.50 => Duration::from_millis(250),
        _ => Duration::from_millis(500),
    }
}

/// Adaptive duty-cycle CPU throttle (cpulimit-style). Each period we run the
/// process for `workingrate * period` then SIGSTOP it for the remainder. We
/// measure the *effective* CPU fraction over the whole period and nudge
/// `workingrate` so that fraction converges to the target — this avoids the
/// on/off oscillation of a naive "stop only when over" scheme. A process that
/// naturally uses less than the cap drives workingrate to 1 (never stopped).
fn cpu_throttle(pid: i32, alive: Arc<AtomicBool>) {
    let period = Duration::from_millis(100);
    let debug = std::env::var_os("DSBX_DEBUG").is_some();

    let mut workingrate = 1.0_f64;
    let mut last_cpu = match cpu_ns(pid) {
        Some(c) => c,
        None => return,
    };
    let mut last_t = Instant::now();

    while alive.load(Ordering::SeqCst) {
        // While paused, don't touch the group (a SIGCONT would un-pause it). We can't be
        // notified out of this — the pause/resume handlers are signal handlers and taking
        // a lock there isn't async-signal-safe — so use a short timed park.
        if PAUSED.load(Ordering::SeqCst) {
            park_throttle(Duration::from_millis(250));
            continue;
        }
        // Live cap (updatable): 0 or >=100 means no throttle (full core).
        let pct = CPU_PCT.load(Ordering::SeqCst);
        if pct == 0 || pct >= 100 {
            // Nothing to enforce. Park rather than spin: polling here cost 10 wakeups/sec
            // per sandbox (plus a needless SIGCONT to the group) to conclude there was
            // nothing to do. `set_live_limits` wakes us the instant a cap appears.
            park_throttle(IDLE_PARK);
            // A park can be arbitrarily long, so the next measurement window would be
            // nonsense — restart the convergence state from now.
            workingrate = 1.0;
            last_cpu = match cpu_ns(pid) {
                Some(c) => c,
                None => return, // tree gone
            };
            last_t = Instant::now();
            continue;
        }
        let limit = pct as f64 / 100.0;
        let twork = period.mul_f64(workingrate.clamp(0.0, 1.0));
        let tsleep = period.checked_sub(twork).unwrap_or_default();

        // Run slice.
        unsafe { libc::kill(-pid, libc::SIGCONT) };
        thread::sleep(twork);
        // Pause slice (skip if we're letting it run the whole period).
        if !tsleep.is_zero() {
            unsafe { libc::kill(-pid, libc::SIGSTOP) };
            thread::sleep(tsleep);
        }

        // Measure effective CPU fraction over the full period just elapsed.
        let now_cpu = match cpu_ns(pid) {
            Some(c) => c,
            None => break, // gone
        };
        let now_t = Instant::now();
        let dcpu = now_cpu.saturating_sub(last_cpu) as f64;
        let dwall = now_t.duration_since(last_t).as_nanos() as f64;
        last_cpu = now_cpu;
        last_t = now_t;
        let pcpu = if dwall > 0.0 { dcpu / dwall } else { limit };

        workingrate = converge_workingrate(workingrate, pcpu, limit);

        if debug {
            eprintln!(
                "[dsbx-dbg] pcpu={:.3} workingrate={:.3} target={:.3}",
                pcpu, workingrate, limit
            );
        }
    }
    // Never leave the process stopped on teardown.
    unsafe { libc::kill(-pid, libc::SIGCONT) };
}

/// Adjust the duty-cycle working rate so the measured CPU fraction `pcpu`
/// converges to `limit`. Pure (no I/O) so it can be unit-tested. When the process
/// ran below the cap (low `pcpu`) the rate rises toward 1 (stop throttling).
fn converge_workingrate(workingrate: f64, pcpu: f64, limit: f64) -> f64 {
    if pcpu > 0.0001 {
        (workingrate / pcpu * limit).clamp(0.0, 1.0)
    } else {
        1.0
    }
}

/// Total CPU time (user+system, ns) summed across the process group, or None if
/// the tree is gone. Group-wide so a forking workload is throttled as a unit.
fn cpu_ns(pid: i32) -> Option<u64> {
    sys::group_cpu_ns(pid)
}

#[cfg(test)]
mod tests {
    use super::converge_workingrate;
    use super::*;

    /// The sampler used to poll every 100ms forever. Enforcement only needs to be prompt
    /// as the footprint nears the cap (the cap is reactive by design), so it must stay at
    /// 100ms there — but back off with headroom, and especially when there's no cap at all
    /// (the common case), where we're only tracking peak usage for the summary. Timer
    /// wakeups, not CPU%, are what cost power on Apple Silicon.
    #[test]
    fn sampler_backs_off_with_headroom_but_stays_prompt_near_the_cap() {
        let gib = 1u64 << 30;
        // No cap: peak tracking only -> slow.
        assert_eq!(sampler_interval(0, 500 * gib), Duration::from_secs(1));
        // Near the cap: as responsive as it ever was.
        assert_eq!(
            sampler_interval(10 * gib, 9 * gib),
            Duration::from_millis(100)
        );
        // Mid-range and idle: progressively cheaper.
        assert_eq!(
            sampler_interval(10 * gib, 6 * gib),
            Duration::from_millis(250)
        );
        assert_eq!(sampler_interval(10 * gib, gib), Duration::from_millis(500));
        // Monotonic: more headroom must never sample *more* often.
        assert!(
            sampler_interval(10 * gib, 9 * gib) < sampler_interval(10 * gib, 6 * gib)
                && sampler_interval(10 * gib, 6 * gib) < sampler_interval(10 * gib, gib),
            "interval must grow with headroom"
        );
    }

    /// A parked throttle must wake promptly when a cap is applied (`dsbx update --cpu N`)
    /// or on shutdown — otherwise enforcement would lag by IDLE_PARK and every sandbox's
    /// exit would stall on the join.
    #[test]
    fn parked_throttle_is_woken_by_a_cap_change() {
        let woke = std::sync::Arc::new(AtomicBool::new(false));
        let w = woke.clone();
        let h = thread::spawn(move || {
            park_throttle(Duration::from_secs(30)); // would hang without a notify
            w.store(true, Ordering::SeqCst);
        });
        thread::sleep(Duration::from_millis(150)); // let it actually park
        set_live_limits(&Limits {
            cpu_percent: Some(25),
            ..Default::default()
        });
        h.join().unwrap();
        assert!(
            woke.load(Ordering::SeqCst),
            "a cap change must wake the park"
        );
        set_live_limits(&Limits::default()); // clean slate for other tests
    }

    #[test]
    fn converge_reduces_rate_when_over_limit() {
        // At full CPU (pcpu=1.0) targeting 25%, the rate should head toward 0.25.
        let wr = converge_workingrate(1.0, 1.0, 0.25);
        assert!((wr - 0.25).abs() < 1e-9);
    }

    #[test]
    fn converge_clamps_to_unit_interval() {
        // Process well under the cap -> rate rises but never exceeds 1.0.
        assert_eq!(converge_workingrate(1.0, 0.1, 0.5), 1.0);
        // Idle process (pcpu ~ 0) -> full rate (stop throttling).
        assert_eq!(converge_workingrate(0.3, 0.0, 0.25), 1.0);
        // Never negative.
        assert!(converge_workingrate(0.0, 1.0, 0.25) >= 0.0);
    }
}
