//! Thin FFI layer for macOS interfaces not exposed by the `libc` crate.
//!
//! `sandbox_init` is an API-deprecated-but-still-shipping function in
//! libSystem. We declare it ourselves and feed it inline SBPL.

use std::ffi::c_char;
use std::os::raw::{c_int, c_void};

extern "C" {
    /// int sandbox_init(const char *profile, uint64_t flags, char **errorbuf);
    pub fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> c_int;
    /// void sandbox_free_error(char *errorbuf);
    pub fn sandbox_free_error(errorbuf: *mut c_char);
}

/// flags=0 means `profile` is an inline SBPL string (not a named profile).
pub const SANDBOX_INLINE: u64 = 0;

// setpriority(PRIO_DARWIN_PROCESS, pid, PRIO_DARWIN_BG) moves a process into the
// background QoS tier: throttled CPU scheduling and I/O. Public behavior, but the
// constants are not always surfaced by libc.
pub const PRIO_DARWIN_PROCESS: c_int = 4;
pub const PRIO_DARWIN_BG: c_int = 0x1000;

/// Resident memory + CPU snapshot for a pid, via proc_pid_rusage(RUSAGE_INFO_V4).
/// We re-declare the syscall and the slice of the struct we read to avoid
/// depending on libc's struct layout tracking the SDK exactly.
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
}

pub const RUSAGE_INFO_V4: c_int = 4;

extern "C" {
    /// int proc_pid_rusage(int pid, int flavor, rusage_info_t *buffer);
    pub fn proc_pid_rusage(pid: c_int, flavor: c_int, buffer: *mut c_void) -> c_int;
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
