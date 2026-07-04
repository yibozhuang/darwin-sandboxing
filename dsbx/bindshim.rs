//! The bind() interposer, as a `no_std` Rust cdylib (compiled by `build.rs`, not
//! part of the dsbx crate itself). Injected into a sandbox via
//! `DYLD_INSERT_LIBRARIES`; inert unless the sandbox env sets `DSBX_BIND_IP`. When an
//! app binds the IPv4 wildcard (`0.0.0.0`), we rewrite it to `DSBX_BIND_IP` so
//! co-located sandboxes each land on their own address and never collide on a shared
//! port — with zero changes to the app. The macOS stand-in for a per-sandbox IP (there is
//! no network namespace to give each sandbox its own).
//!
//! `no_std` + libc FFI keeps it ~50 KB (no Rust runtime). We interpose via a
//! `__DATA,__interpose` entry pairing `dsbx_bind` with libc's `bind`; dyld leaves the
//! interposer's own reference to `bind` pointing at libc, so calling `bind()` here
//! recurses into libc, not back into us. Only `INADDR_ANY` is rewritten; an app that
//! deliberately binds a specific address is left alone. IPv6 wildcard is a follow-up.

#![no_std]
#![allow(non_camel_case_types)]

use core::ffi::c_void;

type c_int = i32;
type socklen_t = u32;

#[repr(C)]
struct sockaddr {
    sa_len: u8,
    sa_family: u8,
    sa_data: [u8; 14],
}
#[repr(C)]
#[derive(Clone, Copy)]
struct in_addr {
    s_addr: u32,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct sockaddr_in {
    sin_len: u8,
    sin_family: u8,
    sin_port: u16,
    sin_addr: in_addr,
    sin_zero: [u8; 8],
}
const AF_INET: u8 = 2;

extern "C" {
    fn bind(fd: c_int, addr: *const sockaddr, len: socklen_t) -> c_int;
    fn getenv(name: *const u8) -> *const u8;
    fn inet_pton(af: c_int, src: *const u8, dst: *mut c_void) -> c_int;
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// # Safety: called by dyld in place of `bind`.
#[no_mangle]
pub unsafe extern "C" fn dsbx_bind(fd: c_int, addr: *const sockaddr, len: socklen_t) -> c_int {
    if !addr.is_null() && (*addr).sa_family == AF_INET {
        let sin = addr as *const sockaddr_in;
        if (*sin).sin_addr.s_addr == 0 {
            // 0.0.0.0 wildcard
            let ip = getenv(b"DSBX_BIND_IP\0".as_ptr());
            if !ip.is_null() {
                let mut copy: sockaddr_in = *sin;
                let dst = &mut copy.sin_addr as *mut in_addr as *mut c_void;
                if inet_pton(AF_INET as c_int, ip, dst) == 1 {
                    return bind(
                        fd,
                        &copy as *const sockaddr_in as *const sockaddr,
                        core::mem::size_of::<sockaddr_in>() as socklen_t,
                    );
                }
            }
        }
    }
    bind(fd, addr, len)
}

type BindFn = unsafe extern "C" fn(c_int, *const sockaddr, socklen_t) -> c_int;

#[repr(C)]
struct Interpose {
    replacement: *const c_void,
    replacee: *const c_void,
}
unsafe impl Sync for Interpose {}

#[link_section = "__DATA,__interpose"]
#[used]
static _INTERPOSE_BIND: Interpose = Interpose {
    replacement: dsbx_bind as BindFn as *const c_void,
    replacee: bind as BindFn as *const c_void,
};
