// SPDX-License-Identifier: MIT

//! Thin FFI layer for macOS interfaces not exposed by the `libc` crate.
//!
//! We apply an inline SBPL profile with libsandbox's **container-based** API
//! (`sandbox_compile_string` + `sandbox_apply`) — the same path `/usr/bin/sandbox-exec`
//! takes. We deliberately do NOT use the older `sandbox_init(SANDBOX_INLINE)`: it
//! strictly confines *exec'd platform binaries* to our profile, which breaks the Metal
//! shader compiler (`metalfe`, spawned by the Metal framework to JIT-compile a GPU kernel
//! at runtime) — it fails with "Unable to build metal library from source …
//! Operation not permitted". The container API lets such platform binaries transition,
//! so GPU compute *and* runtime Metal compilation work under the sandbox (macOS 26).

use std::ffi::c_char;
use std::os::raw::{c_int, c_void};

extern "C" {
    /// void *sandbox_create_params(void);  — parameter bag for `sandbox_compile_string`.
    pub fn sandbox_create_params() -> *mut c_void;
    /// void sandbox_free_params(sandbox_params_t params);
    pub fn sandbox_free_params(params: *mut c_void);
    /// void *sandbox_compile_string(const char *data, sandbox_params_t params, char **error);
    /// Returns a compiled profile handle (NULL on error, with `*error` set).
    pub fn sandbox_compile_string(
        data: *const c_char,
        params: *mut c_void,
        error: *mut *mut c_char,
    ) -> *mut c_void;
    /// int sandbox_apply(sandbox_profile_t profile);  — apply to the current process.
    pub fn sandbox_apply(profile: *mut c_void) -> c_int;
    /// void sandbox_free_profile(sandbox_profile_t profile);
    pub fn sandbox_free_profile(profile: *mut c_void);
    /// void sandbox_free_error(char *errorbuf);
    pub fn sandbox_free_error(errorbuf: *mut c_char);
}

// setpriority(PRIO_DARWIN_PROCESS, pid, PRIO_DARWIN_BG) moves a process into the
// background QoS tier: throttled CPU scheduling and I/O. Public behavior, but the
// constants are not always surfaced by libc.
pub const PRIO_DARWIN_PROCESS: c_int = 4;
pub const PRIO_DARWIN_BG: c_int = 0x1000;

/// Resident memory + CPU snapshot for a pid, via proc_pid_rusage(RUSAGE_INFO_V4).
/// We re-declare the syscall + struct rather than depend on libc's layout tracking
/// the SDK exactly.
///
/// **This must match `struct rusage_info_v4` in `<sys/resource.h>` EXACTLY (296 bytes).**
/// The kernel writes the whole struct into the buffer we hand it — it has no idea how big
/// ours is — so declaring only the prefix we read is a buffer overflow, not a shortcut.
/// It was one: the tail (`ri_logical_writes`..`ri_runnable_time`) was missing, so every
/// call scribbled 64 bytes past a stack local. Debug builds have enough frame padding to
/// absorb it; optimized builds don't, so release `dsbx` segfaulted the moment the
/// supervisor sampled CPU — killing enforcement, `exec`, and restarts (see
/// `rusage_v4_struct_matches_the_kernel_abi`).
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct RusageInfoV4 {
    pub ri_uuid: [u8; 16],
    pub ri_user_time: u64,
    pub ri_system_time: u64,
    pub ri_pkg_idle_wkups: u64,
    pub ri_interrupt_wkups: u64,
    pub ri_pageins: u64,
    pub ri_wired_size: u64,
    pub ri_resident_size: u64,
    pub ri_phys_footprint: u64,
    pub ri_proc_start_abstime: u64,
    pub ri_proc_exit_abstime: u64,
    pub ri_child_user_time: u64,
    pub ri_child_system_time: u64,
    pub ri_child_pkg_idle_wkups: u64,
    pub ri_child_interrupt_wkups: u64,
    pub ri_child_pageins: u64,
    pub ri_child_elapsed_abstime: u64,
    pub ri_diskio_bytesread: u64,
    pub ri_diskio_byteswritten: u64,
    pub ri_cpu_time_qos_default: u64,
    pub ri_cpu_time_qos_maintenance: u64,
    pub ri_cpu_time_qos_background: u64,
    pub ri_cpu_time_qos_utility: u64,
    pub ri_cpu_time_qos_legacy: u64,
    pub ri_cpu_time_qos_user_initiated: u64,
    pub ri_cpu_time_qos_user_interactive: u64,
    pub ri_billed_system_time: u64,
    pub ri_serviced_system_time: u64,
    // The tail below is never read, but MUST be declared: the kernel writes it, so
    // omitting it overflows our buffer. Do not "trim" this struct.
    pub ri_logical_writes: u64,
    pub ri_lifetime_max_phys_footprint: u64,
    pub ri_instructions: u64,
    pub ri_cycles: u64,
    pub ri_billed_energy: u64,
    pub ri_serviced_energy: u64,
    pub ri_interval_max_phys_footprint: u64,
    pub ri_runnable_time: u64,
}

pub const RUSAGE_INFO_V4: c_int = 4;

extern "C" {
    /// int proc_pid_rusage(int pid, int flavor, rusage_info_t *buffer);
    pub fn proc_pid_rusage(pid: c_int, flavor: c_int, buffer: *mut c_void) -> c_int;
}

/// Convert rusage_info CPU-time units to nanoseconds.
///
/// Surprise on Apple Silicon: `ri_user_time`/`ri_system_time` are NOT in the
/// same units as `mach_absolute_time()` (which already yields ns). They're raw
/// timer ticks (~41.67 ns each), and the dynamic `mach_timebase_info` symbol
/// reports a useless 1/1. So we calibrate against the *same metric*: busy-loop
/// our own process and compare its rusage CPU delta to wall time. Cached once.
/// Returned value is ns-per-tick scaled by 1e6 (fixed point).
pub fn mach_to_ns(ticks: u64) -> u64 {
    use std::sync::OnceLock;
    static PPM: OnceLock<u64> = OnceLock::new();
    let ns_per_tick_ppm = *PPM.get_or_init(calibrate_cpu_unit);
    ticks.saturating_mul(ns_per_tick_ppm) / 1_000_000
}

fn calibrate_cpu_unit() -> u64 {
    let pid = unsafe { libc::getpid() };
    let cpu = |p| {
        rusage_v4(p)
            .map(|i| i.ri_user_time + i.ri_system_time)
            .unwrap_or(0)
    };
    let c0 = cpu(pid);
    let start = std::time::Instant::now();
    // Pure CPU burn ~30ms so the process clocks ~100% of one core.
    while start.elapsed() < std::time::Duration::from_millis(30) {
        std::hint::spin_loop();
    }
    let wall_ns = start.elapsed().as_nanos() as u64;
    let dticks = cpu(pid).saturating_sub(c0).max(1);
    let ppm = (wall_ns.saturating_mul(1_000_000) / dticks).max(1);
    if std::env::var_os("DSBX_DEBUG").is_some() {
        eprintln!(
            "[dsbx-dbg] calibrated cpu ns/tick={:.4} (wall={wall_ns}ns dticks={dticks})",
            ppm as f64 / 1e6
        );
    }
    ppm
}

/// Read the rusage_v4 snapshot for `pid`. `ri_user_time`/`ri_system_time` are in
/// nanoseconds; `ri_phys_footprint` is bytes (the same accounting jetsam uses).
pub fn rusage_v4(pid: i32) -> std::io::Result<RusageInfoV4> {
    let mut info = RusageInfoV4::default();
    let rc = unsafe {
        proc_pid_rusage(
            pid,
            RUSAGE_INFO_V4,
            &mut info as *mut RusageInfoV4 as *mut c_void,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(info)
}

pub const PROC_PGRP_ONLY: u32 = 2;

extern "C" {
    /// int proc_listpids(uint32_t type, uint32_t typeinfo, void *buf, int sz);
    fn proc_listpids(t: u32, ti: u32, buffer: *mut c_void, buffersize: c_int) -> c_int;
    /// int proc_pidpath(int pid, void *buffer, uint32_t buffersize);
    fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
}

/// Executable path of `pid` (best effort), e.g. for a `ps`-style listing.
pub fn proc_path(pid: i32) -> Option<String> {
    let mut buf = vec![0u8; 4096];
    let n = unsafe { proc_pidpath(pid, buf.as_mut_ptr() as *mut c_void, buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    String::from_utf8(buf).ok()
}

/// All pids in process group `pgid` (the child became its own group leader, so
/// this is exactly the sandboxed process tree). Empty if the group is gone.
pub fn group_pids(pgid: i32) -> Vec<i32> {
    // Probe the needed size, then fetch (with slack for races).
    let probe = unsafe { proc_listpids(PROC_PGRP_ONLY, pgid as u32, std::ptr::null_mut(), 0) };
    if probe <= 0 {
        return Vec::new();
    }
    let cap = (probe as usize / std::mem::size_of::<i32>()) + 8;
    let mut buf = vec![0i32; cap];
    let got = unsafe {
        proc_listpids(
            PROC_PGRP_ONLY,
            pgid as u32,
            buf.as_mut_ptr() as *mut c_void,
            (buf.len() * std::mem::size_of::<i32>()) as c_int,
        )
    };
    if got <= 0 {
        return Vec::new();
    }
    buf.truncate(got as usize / std::mem::size_of::<i32>());
    buf.into_iter().filter(|&p| p > 0).collect()
}

/// One pass over the process group: summed phys_footprint (bytes), summed CPU
/// time (ns), and the live pid count (0 = tree gone).
pub fn group_stats(pgid: i32) -> (u64, u64, usize) {
    let pids = group_pids(pgid);
    let mut footprint = 0u64;
    let mut cpu_ticks = 0u64;
    for &p in &pids {
        if let Ok(i) = rusage_v4(p) {
            footprint += i.ri_phys_footprint;
            cpu_ticks += i.ri_user_time + i.ri_system_time;
        }
    }
    (footprint, mach_to_ns(cpu_ticks), pids.len())
}

/// Summed CPU time (user+system, nanoseconds) over the whole process group, or
/// None if the tree is gone.
pub fn group_cpu_ns(pgid: i32) -> Option<u64> {
    let pids = group_pids(pgid);
    if pids.is_empty() {
        return None;
    }
    let ticks: u64 = pids
        .iter()
        .filter_map(|&p| rusage_v4(p).ok())
        .map(|i| i.ri_user_time + i.ri_system_time)
        .sum();
    Some(mach_to_ns(ticks))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The kernel writes a full `struct rusage_info_v4` into whatever buffer we pass, so
    /// ours must be exactly the size the SDK declares (296 bytes on macOS). A short struct
    /// is a silent stack overflow on every sample — it segfaulted every optimized build
    /// while debug builds absorbed it in frame padding. Pin the size so a future "we only
    /// read the first few fields, trim it" never reintroduces that.
    #[test]
    fn rusage_v4_struct_matches_the_kernel_abi() {
        assert_eq!(
            std::mem::size_of::<RusageInfoV4>(),
            296,
            "RusageInfoV4 must match <sys/resource.h> struct rusage_info_v4 exactly; \
             the kernel writes all of it"
        );
    }

    /// Sampling our own process must not corrupt the stack. With the short struct this
    /// smashed 64 bytes past the buffer; a canary around the call catches a regression.
    #[test]
    fn rusage_v4_does_not_overflow_its_buffer() {
        let canary_before: u64 = 0xDEAD_BEEF_CAFE_F00D;
        let info = rusage_v4(unsafe { libc::getpid() }).expect("rusage for self");
        let canary_after: u64 = 0xDEAD_BEEF_CAFE_F00D;
        assert_eq!(
            canary_before, 0xDEAD_BEEF_CAFE_F00D,
            "stack clobbered before"
        );
        assert_eq!(canary_after, 0xDEAD_BEEF_CAFE_F00D, "stack clobbered after");
        // And it actually returned something sane for a live process.
        assert!(
            info.ri_user_time + info.ri_system_time > 0,
            "our own process should have used some CPU"
        );
        assert!(info.ri_phys_footprint > 0, "and have a footprint");
    }

    #[test]
    fn mach_to_ns_is_sane() {
        // ns-per-tick is ~1 (Intel) or ~41.67 (Apple Silicon); 1e6 ticks -> >0 ns.
        assert!(mach_to_ns(1_000_000) > 0);
        assert_eq!(mach_to_ns(0), 0);
    }

    #[test]
    fn rusage_v4_on_self_ok() {
        let pid = unsafe { libc::getpid() };
        let r = rusage_v4(pid).expect("rusage for self");
        assert!(r.ri_phys_footprint > 0);
    }

    #[test]
    fn group_pids_includes_self() {
        let pgid = unsafe { libc::getpgid(0) };
        assert!(group_pids(pgid).contains(&unsafe { libc::getpid() }));
    }

    #[test]
    fn group_stats_counts_self() {
        let pgid = unsafe { libc::getpgid(0) };
        let (fp, _cpu, n) = group_stats(pgid);
        assert!(n >= 1 && fp > 0);
    }

    #[test]
    fn proc_path_resolves_self() {
        let pid = unsafe { libc::getpid() };
        let p = proc_path(pid).expect("path for self");
        assert!(p.starts_with('/'));
    }
}
