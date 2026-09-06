// SPDX-License-Identifier: MIT

//! The bind() interposer, as a `no_std` Rust cdylib (compiled by `build.rs`, not
//! part of the dsbx crate itself). Injected into a sandbox via
//! `DYLD_INSERT_LIBRARIES`; inert unless the sandbox env sets `DSBX_BIND_IP`. When an
//! app binds a **wildcard** address, we rewrite it to the sandbox's own address so
//! co-located sandboxes each land on their own IP and never collide on a shared
//! port — with zero changes to the app. The macOS stand-in for a per-sandbox IP (there is
//! no network namespace to give each sandbox its own).
//!
//! **Both families are rewritten, and the IPv6 one is not optional.** macOS defaults to
//! dual-stack sockets (`net.inet6.ip6.v6only = 0`), so a socket bound to `[::]` also
//! receives IPv4 traffic — for *every* address on the node, delivered as a v4-mapped
//! address. Go's `net.Listen("tcp", ":8080")` and Node's `server.listen(8080)` both bind
//! `[::]` by default, so leaving IPv6 alone would not merely mean "no IPv6 support": those
//! sandboxes would capture their co-located siblings' ports and receive traffic addressed
//! to the siblings' IPs. Handling `[::]` is what makes the per-sandbox IP model hold for
//! ordinary workloads, not an IPv6 feature.
//!
//! What each wildcard becomes:
//!
//! | app binds | socket | rewritten to |
//! |---|---|---|
//! | `0.0.0.0` | IPv4 | `$DSBX_BIND_IP` |
//! | `[::]` / `[::ffff:0.0.0.0]` | dual-stack (`v6only = 0`) | `[::ffff:$DSBX_BIND_IP]` |
//! | `[::]` | `v6only = 1` | `$DSBX_BIND_IP6`, or left alone if unset |
//!
//! A dual-stack socket can only be bound to ONE address, so it is bound in the family the
//! sandbox is actually reachable over — which is whichever of the two variables was set.
//! `DSBX_BIND_IP` (v4) therefore wins by default, in its v4-mapped form. `DSBX_BIND_IP6` is
//! honoured first only for a socket that asked for IPv6 *exclusively*, where a v4-mapped
//! bind would be rejected outright.
//!
//! `no_std` + libc FFI keeps it ~50 KB (no Rust runtime). We interpose via a
//! `__DATA,__interpose` entry pairing `dsbx_bind` with libc's `bind`; dyld leaves the
//! interposer's own reference to `bind` pointing at libc, so calling `bind()` here
//! recurses into libc, not back into us. Only wildcards are *rewritten*; an app that names a
//! specific address is left alone **by the rewrite** — which used to be the end of the story
//! and no longer is. Where the launcher set `listen_ports`, a declared port is served by
//! handing over a socket bound before the sandbox existed, and every other bind is refused
//! by the profile. So "left alone" describes this rewrite, not what the sandbox can achieve.
//!
//! The same dylib gives a sandbox's **outbound** traffic its own identity: `connect`,
//! `connectx`, `sendto` and `sendmsg` all pin the source address to `DSBX_BIND_IP` when the
//! destination falls inside `DSBX_BIND_NET`. All four, because there is no single entry
//! point: a datagram socket usually never calls `connect` at all, and `connectx` is a
//! separate path that macOS's own tools take — `nc` among them. Covering only some of them
//! is not a partial feature but a broken one: a sandbox whose source is left unpinned has
//! its traffic dropped by the very anti-spoof rule meant to protect it, silently, because
//! `block drop` sends no RST. That was found on a live node, not here.
//!
//! **Everything in this file is a compatibility mechanism, not an enforcement boundary.**
//! dyld interposition is cooperative: a SIP-protected binary never loads this dylib at all
//! (macOS strips `DYLD_INSERT_LIBRARIES` from one), a static binary need not, and a raw
//! syscall goes straight past it. So nothing here may be relied on for a security property.
//!
//! Which is why neither of the two properties rests on it:
//!
//! * **which address a sandbox may listen on** — enforced by the profile, which denies the
//!   process *every* IP bind while its declared ports are handed to it already bound
//!   (`Isolation::listen_ports`). Seatbelt cannot filter a bind by address — its `local ip`
//!   filter takes only `*` or `localhost`, and `localhost` matches any address the machine
//!   holds — so the operation is removed instead of restricted. A process that sheds this
//!   dylib gains nothing: the bind is refused in the kernel either way.
//! * **which address it may send from** — enforced outside the sandbox by pf, matching on
//!   the uid the process runs as, which `isolation.uid` makes per-sandbox and no workload
//!   can change.
//!
//! Escaping the injection therefore costs a workload its *connectivity*, not its
//! confinement: unpinned traffic is dropped by the anti-spoof rule rather than admitted
//! under a neighbour's identity.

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
/// macOS `sockaddr_in6` (28 bytes; verified against `<netinet/in.h>`).
#[repr(C)]
#[derive(Clone, Copy)]
struct sockaddr_in6 {
    sin6_len: u8,
    sin6_family: u8,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}
const AF_INET: u8 = 2;
const AF_INET6: u8 = 30; // Darwin's value; NOT Linux's 10
const IPPROTO_IPV6: c_int = 41;
const IPV6_V6ONLY: c_int = 27;

extern "C" {
    fn bind(fd: c_int, addr: *const sockaddr, len: socklen_t) -> c_int;
    fn connect(fd: c_int, addr: *const sockaddr, len: socklen_t) -> c_int;
    fn sendto(
        fd: c_int,
        buf: *const c_void,
        len: usize,
        flags: c_int,
        addr: *const sockaddr,
        addrlen: socklen_t,
    ) -> isize;
    fn sendmsg(fd: c_int, msg: *const msghdr, flags: c_int) -> isize;
    fn getenv(name: *const u8) -> *const u8;
    fn inet_pton(af: c_int, src: *const u8, dst: *mut c_void) -> c_int;
    fn getsockopt(
        fd: c_int,
        level: c_int,
        name: c_int,
        val: *mut c_void,
        len: *mut socklen_t,
    ) -> c_int;
    fn getsockname(fd: c_int, addr: *mut sockaddr, len: *mut socklen_t) -> c_int;
    fn dup2(from: c_int, to: c_int) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn connectx(
        fd: c_int,
        endpoints: *const sa_endpoints,
        associd: u32,
        flags: u32,
        iov: *const c_void,
        iovcnt: u32,
        len: *mut usize,
        connid: *mut u32,
    ) -> c_int;
}

/// Darwin's `sa_endpoints_t` (`<sys/socket.h>`) — `connectx` takes the source address here,
/// which is how a source gets chosen **without** a `bind` syscall for the sandbox profile to
/// deny. Field order matters; verified against the header.
#[repr(C)]
struct sa_endpoints {
    sae_srcif: u32,
    sae_srcaddr: *const sockaddr,
    sae_srcaddrlen: socklen_t,
    sae_dstaddr: *const sockaddr,
    sae_dstaddrlen: socklen_t,
}

const SOL_SOCKET: c_int = 0xffff;
const SO_TYPE: c_int = 0x1008;
const SOCK_STREAM: c_int = 1;
const SOCK_DGRAM: c_int = 2;
const F_GETFD: c_int = 1;
const F_SETFD: c_int = 2;
const F_GETFL: c_int = 3;
const F_SETFL: c_int = 4;

/// `SO_TYPE` of `fd`, or -1. Decides which pre-bound socket answers for a port: a launcher
/// takes each port in both types, and handing a datagram socket to a listener (or the
/// reverse) would fail at `listen`/`recvfrom` rather than at the bind we replaced.
unsafe fn sock_type(fd: c_int) -> c_int {
    let mut t: c_int = 0;
    let mut len = core::mem::size_of::<c_int>() as socklen_t;
    if getsockopt(
        fd,
        SOL_SOCKET,
        SO_TYPE,
        &mut t as *mut c_int as *mut c_void,
        &mut len,
    ) == 0
    {
        t
    } else {
        -1
    }
}

/// The descriptor the launcher pre-bound for `port`/`ty`, or -1.
///
/// Reads `DSBX_LISTEN_FDS`: `<port>:<s|d>:<fd>` entries, comma-separated. Parsed by hand
/// because this is `no_std` — and kept strict, since a malformed entry must not be guessed
/// at: giving a process the wrong socket would silently attach it to another port.
unsafe fn prebound_fd(port: u16, ty: c_int) -> c_int {
    let s = getenv(b"DSBX_LISTEN_FDS\0".as_ptr());
    if s.is_null() {
        return -1;
    }
    let want = if ty == SOCK_STREAM {
        b's'
    } else if ty == SOCK_DGRAM {
        b'd'
    } else {
        return -1;
    };
    let mut i = 0usize;
    loop {
        let mut p: u32 = 0;
        let mut digits = 0;
        while *s.add(i) >= b'0' && *s.add(i) <= b'9' {
            p = p.wrapping_mul(10).wrapping_add((*s.add(i) - b'0') as u32);
            i += 1;
            digits += 1;
        }
        if digits == 0 || *s.add(i) != b':' {
            return -1;
        }
        i += 1;
        let tag = *s.add(i);
        i += 1;
        if *s.add(i) != b':' {
            return -1;
        }
        i += 1;
        let mut fd: c_int = 0;
        let mut fdigits = 0;
        while *s.add(i) >= b'0' && *s.add(i) <= b'9' {
            fd = fd.wrapping_mul(10).wrapping_add((*s.add(i) - b'0') as c_int);
            i += 1;
            fdigits += 1;
        }
        if fdigits == 0 {
            return -1;
        }
        if p == port as u32 && tag == want {
            return fd;
        }
        if *s.add(i) != b',' {
            return -1;
        }
        i += 1;
    }
}

/// The port a `bind` is asking for, or 0 (which also covers "ephemeral" — nothing to hand
/// over for a port the kernel picks).
unsafe fn requested_port(addr: *const sockaddr, len: socklen_t) -> u16 {
    match (*addr).sa_family {
        AF_INET if len as usize >= core::mem::size_of::<sockaddr_in>() => {
            u16::from_be((*(addr as *const sockaddr_in)).sin_port)
        }
        AF_INET6 if len as usize >= core::mem::size_of::<sockaddr_in6>() => {
            u16::from_be((*(addr as *const sockaddr_in6)).sin6_port)
        }
        _ => 0,
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// Is this the IPv6 wildcard the app wants bound everywhere — `::` or its v4-mapped
/// spelling `::ffff:0.0.0.0`? Both mean "every address", and both must be pinned.
fn is_v6_wildcard(a: &[u8; 16]) -> bool {
    // ::  — all zero
    if a.iter().all(|b| *b == 0) {
        return true;
    }
    // ::ffff:0.0.0.0 — the v4-mapped wildcard
    a[..10].iter().all(|b| *b == 0) && a[10] == 0xff && a[11] == 0xff && a[12..].iter().all(|b| *b == 0)
}

/// Whether the socket was put in IPv6-only mode. A v4-mapped bind is rejected on such a
/// socket, so it decides which address we may substitute.
///
/// Read from the socket, never assumed: macOS ships `v6only = 0` (dual-stack) but it is a
/// sysctl an operator can flip and a `setsockopt` any app can call, and guessing wrong
/// means either a failed bind or a sandbox left on the wildcard.
unsafe fn v6only(fd: c_int) -> bool {
    let mut on: c_int = 0;
    let mut len = core::mem::size_of::<c_int>() as socklen_t;
    let rc = getsockopt(
        fd,
        IPPROTO_IPV6,
        IPV6_V6ONLY,
        &mut on as *mut c_int as *mut c_void,
        &mut len,
    );
    rc == 0 && on != 0
}

/// Write `::ffff:<v4>` into `out` from a dotted-quad string. Returns false if it isn't one.
unsafe fn v4_mapped(ip: *const u8, out: &mut [u8; 16]) -> bool {
    *out = [0; 16];
    out[10] = 0xff;
    out[11] = 0xff;
    inet_pton(AF_INET as c_int, ip, out.as_mut_ptr().add(12) as *mut c_void) == 1
}

/// # Safety: called by dyld in place of `bind`.
#[no_mangle]
pub unsafe extern "C" fn dsbx_bind(fd: c_int, addr: *const sockaddr, len: socklen_t) -> c_int {
    if addr.is_null() {
        return bind(fd, addr, len);
    }
    // Hand over the socket the launcher already bound for this port, ignoring the address
    // the caller asked for. That substitution is the point: the caller cannot name an
    // address it does not own, because it is not the one binding. `dup2` puts our socket
    // at its descriptor, so everything after — `listen`, `accept`, `recvfrom` — works on a
    // socket that was bound to this sandbox's address before the sandbox existed.
    //
    // Nothing here is load-bearing for security: if it doesn't fire we fall through to a
    // real `bind`, which the profile denies for exactly these ports. The mechanism enforces;
    // this only keeps unmodified servers working.
    let port = requested_port(addr, len);
    if port != 0 {
        let pre = prebound_fd(port, sock_type(fd));
        if pre >= 0 {
            // Event loops commonly configure nonblocking I/O before bind. dup2 replaces
            // the open file description and clears close-on-exec, so preserve both sets
            // of flags instead of silently turning the next accept into a blocking call.
            let status = fcntl(fd, F_GETFL);
            let descriptor = fcntl(fd, F_GETFD);
            if status < 0 || descriptor < 0 || dup2(pre, fd) != fd {
                return -1;
            }
            if fcntl(fd, F_SETFL, status) < 0 || fcntl(fd, F_SETFD, descriptor) < 0 {
                return -1;
            }
            return 0;
        }
    }
    match (*addr).sa_family {
        // The caller's `len` bounds what we may read: a short sockaddr is the caller's bug,
        // but reading past it would be ours.
        AF_INET if len as usize >= core::mem::size_of::<sockaddr_in>() => {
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
        AF_INET6 if len as usize >= core::mem::size_of::<sockaddr_in6>() => {
            let sin6 = addr as *const sockaddr_in6;
            if is_v6_wildcard(&(*sin6).sin6_addr) {
                let mut copy: sockaddr_in6 = *sin6;
                let ip4 = getenv(b"DSBX_BIND_IP\0".as_ptr());
                let ip6 = getenv(b"DSBX_BIND_IP6\0".as_ptr());
                // An IPv6-only socket can only take a real IPv6 address; a dual-stack one
                // is bound in the family the sandbox is actually reachable over, which
                // means the v4-mapped address whenever there is one.
                let rewritten = if v6only(fd) {
                    !ip6.is_null()
                        && inet_pton(
                            AF_INET6 as c_int,
                            ip6,
                            copy.sin6_addr.as_mut_ptr() as *mut c_void,
                        ) == 1
                } else if !ip4.is_null() {
                    v4_mapped(ip4, &mut copy.sin6_addr)
                } else {
                    !ip6.is_null()
                        && inet_pton(
                            AF_INET6 as c_int,
                            ip6,
                            copy.sin6_addr.as_mut_ptr() as *mut c_void,
                        ) == 1
                };
                if rewritten {
                    copy.sin6_len = core::mem::size_of::<sockaddr_in6>() as u8;
                    return bind(
                        fd,
                        &copy as *const sockaddr_in6 as *const sockaddr,
                        core::mem::size_of::<sockaddr_in6>() as socklen_t,
                    );
                }
            }
        }
        _ => {}
    }
    bind(fd, addr, len)
}

// ---- connect(): give the sandbox's OUTBOUND traffic its own identity ----------------
//
// `bind()` decides where a sandbox *listens*; it says nothing about the source address of
// a connection the sandbox *opens*. Nothing does — an unbound socket's source is chosen by
// the route, so every sandbox on a host shares whatever address that interface holds. Its
// traffic then arrives carrying the *host's* identity, not the sandbox's, and a caller
// filtering on source addresses can neither admit the sandboxes it named nor tell two
// co-located ones apart.
//
// So: when a connection is headed into the address range the sandbox was given, pin its
// source to the sandbox's own address first. Scoped by `DSBX_BIND_NET` (a CIDR) and inert
// without it, because the scope is load-bearing rather than tidiness — pinning that source
// on a connection leaving for the wider network would send packets from an address the
// upstream has never heard of, and break egress entirely.

/// Parse `"a.b.c.d/len"` into (network, prefix-len), network byte order. `None` on anything
/// malformed — an unparseable scope disables the pinning rather than guessing at one.
unsafe fn parse_cidr(s: *const u8) -> Option<(u32, u8)> {
    let mut i = 0usize;
    while *s.add(i) != 0 && *s.add(i) != b'/' {
        i += 1;
        if i >= 16 {
            return None; // longer than "255.255.255.255"
        }
    }
    if *s.add(i) != b'/' {
        return None;
    }
    let mut buf = [0u8; 17]; // address text + NUL, for inet_pton
    let mut k = 0;
    while k < i {
        buf[k] = *s.add(k);
        k += 1;
    }
    let mut net: u32 = 0;
    if inet_pton(
        AF_INET as c_int,
        buf.as_ptr(),
        &mut net as *mut u32 as *mut c_void,
    ) != 1
    {
        return None;
    }
    let (mut j, mut plen, mut digits) = (i + 1, 0u32, 0u32);
    while *s.add(j) != 0 {
        let c = *s.add(j);
        if !c.is_ascii_digit() {
            return None;
        }
        plen = plen * 10 + (c - b'0') as u32;
        if plen > 32 {
            return None;
        }
        digits += 1;
        j += 1;
    }
    if digits == 0 {
        return None;
    }
    Some((net, plen as u8))
}

/// Is `dst` inside `net/plen`? Both addresses arrive in network byte order.
fn in_net(dst: u32, net: u32, plen: u8) -> bool {
    if plen == 0 {
        return true;
    }
    // Compare in host order so the shift is the obvious one; plen is 1..=32 here, so the
    // shift is at most 31 and never overflows.
    let mask = u32::MAX << (32 - plen as u32);
    (u32::from_be(dst) & mask) == (u32::from_be(net) & mask)
}

/// The IPv4 destination of a `connect()`, if it has one — including the v4-mapped form a
/// dual-stack socket uses. A real IPv6 destination yields `None`: there is no IPv6 overlay
/// to scope it against, so such a connection is left exactly as the app made it.
unsafe fn v4_dest(addr: *const sockaddr, len: socklen_t) -> Option<u32> {
    match (*addr).sa_family {
        AF_INET if len as usize >= core::mem::size_of::<sockaddr_in>() => {
            Some((*(addr as *const sockaddr_in)).sin_addr.s_addr)
        }
        AF_INET6 if len as usize >= core::mem::size_of::<sockaddr_in6>() => {
            let a = &(*(addr as *const sockaddr_in6)).sin6_addr;
            let mapped = a[..10].iter().all(|b| *b == 0) && a[10] == 0xff && a[11] == 0xff;
            if mapped {
                Some(u32::from_ne_bytes([a[12], a[13], a[14], a[15]]))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Has the app chosen a source address? UDP acquires an ephemeral port on its first send
/// without choosing an address. Keep pinning each datagram while that address is wildcard.
/// For a stream, an explicit port still means the caller has selected its source endpoint.
unsafe fn unbound(fd: c_int) -> bool {
    let mut ss = [0u8; 128]; // sockaddr_storage
    let mut len = ss.len() as socklen_t;
    if getsockname(fd, ss.as_mut_ptr() as *mut sockaddr, &mut len) != 0 {
        return false;
    }
    let sa = ss.as_ptr() as *const sockaddr;
    let datagram = sock_type(fd) == SOCK_DGRAM;
    match (*sa).sa_family {
        AF_INET if len as usize >= core::mem::size_of::<sockaddr_in>() => {
            let s = &*(ss.as_ptr() as *const sockaddr_in);
            (datagram || s.sin_port == 0) && s.sin_addr.s_addr == 0
        }
        AF_INET6 if len as usize >= core::mem::size_of::<sockaddr_in6>() => {
            let s = &*(ss.as_ptr() as *const sockaddr_in6);
            (datagram || s.sin6_port == 0) && is_v6_wildcard(&s.sin6_addr)
        }
        _ => false,
    }
}

const IPPROTO_IP: c_int = 0;
/// `IP_PKTINFO` — "set src on sent dgram" per `<netinet/in.h>`. The datagram counterpart to
/// `connectx`: it selects a source **per message**, leaving the socket unbound, so no `bind`
/// syscall is needed and none is made.
const IP_PKTINFO: c_int = 26;
/// `IPV6_PKTINFO` in the RFC 3542 API (the value behind `__APPLE_USE_RFC_3542`).
const IPV6_PKTINFO: c_int = 46;

#[repr(C)]
struct iovec {
    iov_base: *const c_void,
    iov_len: usize,
}

/// `<sys/socket.h>`: 12 bytes — length, level, type.
#[repr(C)]
struct cmsghdr {
    cmsg_len: socklen_t,
    cmsg_level: c_int,
    cmsg_type: c_int,
}

/// A sockaddr big enough for either family, aligned so it can be written through a typed
/// pointer. `sockaddr_in6` is the larger at 28 bytes.
#[repr(align(8))]
struct AddrBuf([u8; 28]);

/// Room for the larger of the two pktinfo control messages: `CMSG_LEN(in6_pktinfo)` = 32.
#[repr(align(8))]
struct CmsgBuf([u8; 32]);

/// Build the `PKTINFO` control message that selects `src` as the source address. Returns the
/// control length to hand to `sendmsg`, or 0 if this family has no encoding here.
///
/// The struct bodies are written by hand because this is `no_std`: `in_pktinfo` is
/// `{ u32 ifindex, in_addr spec_dst, in_addr addr }` (12 bytes) and `in6_pktinfo` is
/// `{ in6_addr addr, u32 ifindex }` (20). Control alignment on Darwin is 4 bytes, so at these
/// sizes `CMSG_LEN` and `CMSG_SPACE` coincide and no trailing pad is needed.
unsafe fn pktinfo_cmsg(family: u8, src: &AddrBuf, out: &mut CmsgBuf) -> socklen_t {
    let hdr = out.0.as_mut_ptr() as *mut cmsghdr;
    let data = out.0.as_mut_ptr().add(core::mem::size_of::<cmsghdr>());
    if family == AF_INET {
        let sa = src.0.as_ptr() as *const sockaddr_in;
        let len = (core::mem::size_of::<cmsghdr>() + 12) as socklen_t;
        *hdr = cmsghdr {
            cmsg_len: len,
            cmsg_level: IPPROTO_IP,
            cmsg_type: IP_PKTINFO,
        };
        // ipi_ifindex = 0 (let the route choose), then ipi_spec_dst = our address.
        core::ptr::write_bytes(data, 0, 12);
        core::ptr::copy_nonoverlapping(
            &(*sa).sin_addr as *const in_addr as *const u8,
            data.add(4),
            4,
        );
        len
    } else if family == AF_INET6 {
        let sa = src.0.as_ptr() as *const sockaddr_in6;
        let len = (core::mem::size_of::<cmsghdr>() + 20) as socklen_t;
        *hdr = cmsghdr {
            cmsg_len: len,
            cmsg_level: IPPROTO_IPV6,
            cmsg_type: IPV6_PKTINFO,
        };
        core::ptr::write_bytes(data, 0, 20);
        // ipi6_addr first, then ifindex left at 0.
        core::ptr::copy_nonoverlapping((*sa).sin6_addr.as_ptr(), data, 16);
        len
    } else {
        0
    }
}

/// Write this sandbox's address into `out` in `family`'s shape, port 0 so the kernel still
/// picks the ephemeral port. Returns its length, or 0 if it could not be built.
unsafe fn source_addr(family: u8, ip: *const u8, out: &mut AddrBuf) -> socklen_t {
    if family == AF_INET {
        let sa = out.0.as_mut_ptr() as *mut sockaddr_in;
        *sa = sockaddr_in {
            sin_len: core::mem::size_of::<sockaddr_in>() as u8,
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: in_addr { s_addr: 0 },
            sin_zero: [0; 8],
        };
        let dst = &mut (*sa).sin_addr as *mut in_addr as *mut c_void;
        if inet_pton(AF_INET as c_int, ip, dst) == 1 {
            return core::mem::size_of::<sockaddr_in>() as socklen_t;
        }
    } else {
        let sa = out.0.as_mut_ptr() as *mut sockaddr_in6;
        *sa = sockaddr_in6 {
            sin6_len: core::mem::size_of::<sockaddr_in6>() as u8,
            sin6_family: AF_INET6,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: [0; 16],
            sin6_scope_id: 0,
        };
        // The destination was v4-mapped, so the source must be too.
        if v4_mapped(ip, &mut (*sa).sin6_addr) {
            return core::mem::size_of::<sockaddr_in6>() as socklen_t;
        }
    }
    0
}

/// Should this send be pinned, and if so what to? Writes the source into `out` and returns
/// its length; 0 means "leave this one alone".
///
/// The single decision point behind every interposed send path: the destination is inside
/// the overlay, and the app has not already chosen a source itself.
unsafe fn pin_for(
    fd: c_int,
    addr: *const sockaddr,
    len: socklen_t,
    out: &mut AddrBuf,
) -> socklen_t {
    if addr.is_null() {
        return 0;
    }
    let net = getenv(b"DSBX_BIND_NET\0".as_ptr());
    let ip = getenv(b"DSBX_BIND_IP\0".as_ptr());
    if net.is_null() || ip.is_null() {
        return 0;
    }
    match (v4_dest(addr, len), parse_cidr(net)) {
        (Some(dst), Some((n, p))) if in_net(dst, n, p) && unbound(fd) => {
            source_addr((*addr).sa_family, ip, out)
        }
        _ => 0,
    }
}

/// # Safety: called by dyld in place of `connect`.
#[no_mangle]
pub unsafe extern "C" fn dsbx_connect(fd: c_int, addr: *const sockaddr, len: socklen_t) -> c_int {
    let mut src = AddrBuf([0; 28]);
    let slen = pin_for(fd, addr, len, &mut src);
    if slen != 0 {
        // `connectx` takes the source endpoint directly, so the source is chosen WITHOUT a
        // `bind` syscall. That is what lets the profile deny `network-bind` outright — the
        // deny that closes the last way one sandbox could take a port on another's address.
        // (Measured: a `bind` here is refused under that profile; `connectx` is not.)
        let ep = sa_endpoints {
            sae_srcif: 0,
            sae_srcaddr: src.0.as_ptr() as *const sockaddr,
            sae_srcaddrlen: slen,
            sae_dstaddr: addr,
            sae_dstaddrlen: len,
        };
        return connectx(
            fd,
            &ep,
            0, // SAE_ASSOCID_ANY
            0,
            core::ptr::null(),
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        // Deliberately NOT falling back to a plain `connect` on failure: falling back would
        // send this sandbox's traffic under the node's address, which pf drops anyway — so
        // the app would see a mystery timeout instead of the error connectx just gave us.
    }
    connect(fd, addr, len)
}

/// # Safety: called by dyld in place of `connectx`.
///
/// `connect` is not the only way to open a connection on macOS: `connectx` takes the source
/// and destination as an endpoint pair, and anything using it bypasses the `connect`
/// interposer entirely. `nc` does exactly that — measured on a live node, where its traffic
/// went out under the route's address instead of the sandbox's and was then dropped by the
/// sandbox's *own* anti-spoof rule. A silent timeout, because `block drop` sends no RST.
///
/// So the same pin is applied here. Only when the caller left `sae_srcaddr` unset: a caller
/// that named its own source has made a choice, and overriding it would be the interposer
/// deciding it knows better — the same rule the `bind` path follows for a non-wildcard
/// address.
#[no_mangle]
pub unsafe extern "C" fn dsbx_connectx(
    fd: c_int,
    ep: *const sa_endpoints,
    associd: u32,
    flags: u32,
    iov: *const c_void,
    iovcnt: u32,
    len: *mut usize,
    connid: *mut u32,
) -> c_int {
    if !ep.is_null() && (*ep).sae_srcaddr.is_null() {
        let mut src = AddrBuf([0; 28]);
        let slen = pin_for(fd, (*ep).sae_dstaddr, (*ep).sae_dstaddrlen, &mut src);
        if slen != 0 {
            let pinned = sa_endpoints {
                sae_srcif: (*ep).sae_srcif,
                sae_srcaddr: src.0.as_ptr() as *const sockaddr,
                sae_srcaddrlen: slen,
                sae_dstaddr: (*ep).sae_dstaddr,
                sae_dstaddrlen: (*ep).sae_dstaddrlen,
            };
            return connectx(fd, &pinned, associd, flags, iov, iovcnt, len, connid);
        }
    }
    connectx(fd, ep, associd, flags, iov, iovcnt, len, connid)
}

/// # Safety: called by dyld in place of `sendto`.
///
/// A datagram socket usually never calls `connect` at all — a DNS client, a gossip
/// protocol or anything using Go's `WriteToUDP` just calls `sendto` on an unbound socket,
/// and the kernel then picks a source per packet from the route. Interposing `connect`
/// alone would leave every one of those carrying the node's address instead of the
/// sandbox's, which is precisely the traffic UDP network policy has to match on.
#[no_mangle]
pub unsafe extern "C" fn dsbx_sendto(
    fd: c_int,
    buf: *const c_void,
    len: usize,
    flags: c_int,
    addr: *const sockaddr,
    addrlen: socklen_t,
) -> isize {
    let mut src = AddrBuf([0; 28]);
    let slen = pin_for(fd, addr, addrlen, &mut src);
    if slen != 0 {
        let mut cb = CmsgBuf([0; 32]);
        let clen = pktinfo_cmsg((*addr).sa_family, &src, &mut cb);
        if clen != 0 {
            // Promoted to `sendmsg` purely to carry the control message — same datagram,
            // same destination, now with a source of our choosing and still no `bind`.
            let iov = iovec {
                iov_base: buf,
                iov_len: len,
            };
            let m = msghdr {
                msg_name: addr,
                msg_namelen: addrlen,
                msg_iov: &iov,
                msg_iovlen: 1,
                msg_control: cb.0.as_ptr() as *const c_void,
                msg_controllen: clen,
                msg_flags: 0,
            };
            return sendmsg(fd, &m, flags);
        }
    }
    sendto(fd, buf, len, flags, addr, addrlen)
}

/// macOS `struct msghdr` (48 bytes — verified against `<sys/socket.h>`).
#[repr(C)]
struct msghdr {
    msg_name: *const sockaddr,
    msg_namelen: socklen_t,
    msg_iov: *const iovec,
    msg_iovlen: c_int,
    msg_control: *const c_void,
    msg_controllen: socklen_t,
    msg_flags: c_int,
}

/// # Safety: called by dyld in place of `sendmsg`.
///
/// The same case as [`dsbx_sendto`] with the destination inside a `msghdr`. Covered for the
/// same reason the IPv6 wildcard is: a send path left uninterposed is not a smaller version
/// of the feature, it is a hole in it.
#[no_mangle]
pub unsafe extern "C" fn dsbx_sendmsg(fd: c_int, msg: *const msghdr, flags: c_int) -> isize {
    if !msg.is_null() {
        let mut src = AddrBuf([0; 28]);
        let slen = pin_for(fd, (*msg).msg_name, (*msg).msg_namelen, &mut src);
        // Only when the caller carries no control data of its own. Merging our pktinfo into
        // an existing control buffer would mean rebuilding it, and a fixed no_std buffer
        // cannot hold an arbitrary one, so that case is left alone.
        //
        // Be precise about what that means: a caller supplying its own `IP_PKTINFO` puts
        // **its chosen source on the wire** — measured, not theorised. This interposer is a
        // compatibility mechanism, never the boundary for outbound identity. The boundary is
        // a firewall rule keyed on the uid the sandbox runs as, which no workload can
        // influence; where a launcher has not installed one, there is nothing here that
        // prevents a forged source, and nothing in this file should be read as if there were.
        if slen != 0 && (*msg).msg_controllen == 0 && !(*msg).msg_name.is_null() {
            let mut cb = CmsgBuf([0; 32]);
            let clen = pktinfo_cmsg((*(*msg).msg_name).sa_family, &src, &mut cb);
            if clen != 0 {
                let mut copy = msghdr {
                    msg_name: (*msg).msg_name,
                    msg_namelen: (*msg).msg_namelen,
                    msg_iov: (*msg).msg_iov,
                    msg_iovlen: (*msg).msg_iovlen,
                    msg_control: cb.0.as_ptr() as *const c_void,
                    msg_controllen: clen,
                    msg_flags: (*msg).msg_flags,
                };
                return sendmsg(fd, &mut copy, flags);
            }
        }
    }
    sendmsg(fd, msg, flags)
}

type SockFn = unsafe extern "C" fn(c_int, *const sockaddr, socklen_t) -> c_int;

#[repr(C)]
struct Interpose {
    replacement: *const c_void,
    replacee: *const c_void,
}
unsafe impl Sync for Interpose {}

#[link_section = "__DATA,__interpose"]
#[used]
static _INTERPOSE_BIND: Interpose = Interpose {
    replacement: dsbx_bind as SockFn as *const c_void,
    replacee: bind as SockFn as *const c_void,
};

#[link_section = "__DATA,__interpose"]
#[used]
static _INTERPOSE_CONNECT: Interpose = Interpose {
    replacement: dsbx_connect as SockFn as *const c_void,
    replacee: connect as SockFn as *const c_void,
};

type SendToFn =
    unsafe extern "C" fn(c_int, *const c_void, usize, c_int, *const sockaddr, socklen_t) -> isize;
type SendMsgFn = unsafe extern "C" fn(c_int, *const msghdr, c_int) -> isize;

#[link_section = "__DATA,__interpose"]
#[used]
static _INTERPOSE_SENDTO: Interpose = Interpose {
    replacement: dsbx_sendto as SendToFn as *const c_void,
    replacee: sendto as SendToFn as *const c_void,
};

#[link_section = "__DATA,__interpose"]
#[used]
static _INTERPOSE_SENDMSG: Interpose = Interpose {
    replacement: dsbx_sendmsg as SendMsgFn as *const c_void,
    replacee: sendmsg as SendMsgFn as *const c_void,
};

type ConnectxFn = unsafe extern "C" fn(
    c_int,
    *const sa_endpoints,
    u32,
    u32,
    *const c_void,
    u32,
    *mut usize,
    *mut u32,
) -> c_int;

/// Without this entry an app that opens connections with `connectx` is never pinned, and the
/// anti-spoof rule then drops its traffic — which is how it presented in the field.
#[used]
#[link_section = "__DATA,__interpose"]
static _INTERPOSE_CONNECTX: Interpose = Interpose {
    replacement: dsbx_connectx as ConnectxFn as *const c_void,
    replacee: connectx as ConnectxFn as *const c_void,
};
