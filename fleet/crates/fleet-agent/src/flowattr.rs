//! Which sandbox does an outbound flow belong to?
//!
//! # Why this exists
//!
//! A sandbox's traffic has to leave carrying *its own* address: every `NetworkPolicy` rule
//! matches on a source address, so a packet that leaves under the node's gateway address is
//! anonymous — indistinguishable from any other sandbox on the node, and unusable as an
//! identity by the node receiving it.
//!
//! The injected interposer pins the source for workloads it can reach, but it is not
//! reachable for all of them (a binary carrying the `restricted` flag has
//! `DYLD_INSERT_LIBRARIES` stripped by the kernel, and that propagates to everything it
//! spawns). Those workloads still have to work, and still have to be attributable.
//!
//! pf cannot supply the missing identity. Source translation there is keyed on addresses and
//! ports only: `nat ... user`, `pass out ... nat-to` and `binat ... user` are all rejected by
//! the parser, `nat ... tagged` parses but never matches because NAT is evaluated before the
//! outbound filter that would set the tag, and `route-to ... user` is rejected too. Keying on
//! the *destination* works, but only if the workload aims at a per-sandbox view address —
//! which a workload that resolves a name does not.
//!
//! What is left is to ask the kernel who owns the flow. `proc_listpids` plus
//! `PROC_PIDLISTFDS`/`PROC_PIDFDSOCKETINFO` maps a local port back to the process holding
//! that socket, and `PROC_PIDTBSDINFO` gives its uid — from which the sandbox's address
//! follows directly, because the two are derived from each other
//! (see [`crate::sandbox_ip::uid_for`]). All public API, no entitlement, no kernel extension.
//!
//! # Why it is affordable
//!
//! The lookup is per *flow*, not per packet: the answer is cached and the packet path only
//! pays a verification. A full scan costs a few milliseconds and happens once, on the first
//! packet of a conversation the cache has not seen.
//!
//! # Why a cache here needs care
//!
//! A stale answer is not a slow answer, it is a **wrong identity** — and the source address
//! this produces is what the receiving node's policy will match on. Local ports are reused,
//! so `(protocol, port) -> uid` remembered from a closed socket would hand one sandbox
//! another's address.
//!
//! So an entry records the socket it was derived from (the kernel's own opaque handle) and
//! is confirmed against that exact descriptor before use. A port that has been recycled onto
//! a different socket fails the check and is looked up again rather than trusted.
//!
//! # Sockets that are already gone
//!
//! Looking a flow up when its packet arrives only works while the socket is still open, and
//! for a datagram that is not a given: a workload that sends one packet and closes — or
//! simply exits — leaves nothing to find. Measured, this is not a rare race but the normal
//! outcome: **none** of 30 fire-and-forget datagrams were still attributable by the time the
//! packet came off the tunnel.
//!
//! There are two answers for that, tried in order of cost.
//!
//! First, sockets are also observed *ahead* of the packet. A background sweep records which
//! sandbox holds which local port, and a lookup that finds no live socket falls back to what
//! was last seen there.
//!
//! Second — for a socket too short-lived for any sweep to have caught, which no polling
//! interval can fix — [`crate::pfstate`] asks pf, which records the rule that created each
//! flow's state and keeps that record after the socket is gone.
//!
//! That fallback is only safe because of an asymmetry: sending from a port requires holding
//! it, and a sandbox cannot forge one (raw sockets need privileges it does not have, having
//! dropped to an unprivileged uid). So a port with **no** current owner cannot be in use by
//! anyone else, and the last sandbox seen on it is the only candidate. A port that *is*
//! currently owned never reaches the fallback — the live answer wins. Remembering therefore
//! cannot transfer one sandbox's identity to another; it can only recover the one that was
//! already there.
//!
//! The sweep is scoped to sandbox uids, so the cost is set by how many sandboxes are on the
//! node rather than by everything running on it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------------------
// libproc FFI.
//
// The structs below are transcribed from <sys/proc_info.h>. Transcription can drift — a
// field added upstream silently shifts every offset after it — so nothing here is taken on
// faith: `layout_matches_the_kernel` binds a socket to a known port and asserts this code
// reads that same port and this process's uid back out. Wrong layout, failing test.
// ---------------------------------------------------------------------------------------

const PROC_ALL_PIDS: u32 = 1;
const PROC_PIDLISTFDS: i32 = 1;
const PROC_PIDTBSDINFO: i32 = 3;
const PROC_PIDFDSOCKETINFO: i32 = 3;
const PROX_FDTYPE_SOCKET: u32 = 2;
const SOCKINFO_IN: i32 = 1;
const SOCKINFO_TCP: i32 = 2;

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

unsafe extern "C" {
    fn proc_listpids(t: u32, typeinfo: u32, buffer: *mut libc::c_void, buffersize: i32) -> i32;
    fn proc_pidinfo(
        pid: i32,
        flavor: i32,
        arg: u64,
        buffer: *mut libc::c_void,
        buffersize: i32,
    ) -> i32;
    fn proc_pidfdinfo(
        pid: i32,
        fd: i32,
        flavor: i32,
        buffer: *mut libc::c_void,
        buffersize: i32,
    ) -> i32;
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ProcFdInfo {
    proc_fd: i32,
    proc_fdtype: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VinfoStat {
    vst_dev: u32,
    vst_mode: u16,
    vst_nlink: u16,
    vst_ino: u64,
    vst_uid: u32,
    vst_gid: u32,
    vst_atime: i64,
    vst_atimensec: i64,
    vst_mtime: i64,
    vst_mtimensec: i64,
    vst_ctime: i64,
    vst_ctimensec: i64,
    vst_birthtime: i64,
    vst_birthtimensec: i64,
    vst_size: i64,
    vst_blocks: i64,
    vst_blksize: i32,
    vst_flags: u32,
    vst_gen: u32,
    vst_rdev: u32,
    vst_qspare: [i64; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockbufInfo {
    sbi_cc: u32,
    sbi_hiwat: u32,
    sbi_mbcnt: u32,
    sbi_mbmax: u32,
    sbi_lowat: u32,
    sbi_flags: i16,
    sbi_timeo: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ProcFileInfo {
    fi_openflags: u32,
    fi_status: u32,
    fi_offset: i64,
    fi_type: i32,
    fi_guardflags: u32,
}

/// The leading fields of `socket_info`, up to and including the start of the protocol union.
///
/// The union is deliberately left off: for both socket kinds this cares about — `SOCKINFO_IN`
/// and `SOCKINFO_TCP` — an `in_sockinfo` sits at its very start (`tcp_sockinfo`'s first member
/// is `tcpsi_ini`), so one pair of reads covers both and the rest of the union is irrelevant.
#[repr(C)]
#[derive(Clone, Copy)]
struct SocketInfoHead {
    soi_stat: VinfoStat,
    /// The kernel's opaque handle for this socket. Unique while the socket is alive, which is
    /// what lets a cached entry tell "same socket" from "same port, recycled".
    soi_so: u64,
    soi_pcb: u64,
    soi_type: i32,
    soi_protocol: i32,
    soi_family: i32,
    soi_options: i16,
    soi_linger: i16,
    soi_state: i16,
    soi_qlen: i16,
    soi_incqlen: i16,
    soi_qlimit: i16,
    soi_timeo: i16,
    soi_error: u16,
    soi_oobmark: u32,
    soi_rcv: SockbufInfo,
    soi_snd: SockbufInfo,
    soi_kind: i32,
    rfu_1: u32,
    // `soi_proto` union starts here.
    insi_fport: i32,
    /// Local port, in network byte order in the low half — as the kernel stores it.
    insi_lport: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SocketFdInfoHead {
    pfi: ProcFileInfo,
    psi: SocketInfoHead,
}

/// The leading fields of `proc_bsdinfo`, up to the uid. Nothing past it is read, and the call
/// is given the true struct size so the kernel is never asked to write into a short buffer.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ProcBsdInfoHead {
    pbi_flags: u32,
    pbi_status: u32,
    pbi_xstatus: u32,
    pbi_pid: u32,
    pbi_ppid: u32,
    pbi_uid: u32,
}

/// `sizeof(struct proc_bsdinfo)`. Fixed by the ABI; only the leading fields are mapped above,
/// so this cannot be derived with `size_of` and is stated instead.
const PROC_BSDINFO_SIZE: i32 = 136;

/// Read one socket descriptor. `None` if the fd is not an IPv4/IPv6 socket.
///
/// The buffer is deliberately larger than the mapped prefix: `proc_pidfdinfo` writes a whole
/// `socket_fdinfo` and reports how much it wrote, so over-provisioning keeps this correct if
/// the struct grows, where an exact-size buffer would start failing.
fn socket_at(pid: i32, fd: i32) -> Option<(i32, u16, u64)> {
    let mut buf = [0u8; 1024];
    let n = unsafe {
        proc_pidfdinfo(
            pid,
            fd,
            PROC_PIDFDSOCKETINFO,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len() as i32,
        )
    };
    if (n as usize) < std::mem::size_of::<SocketFdInfoHead>() {
        return None;
    }
    // SAFETY: the kernel reported it wrote at least as many bytes as the mapped prefix.
    let info = unsafe { &*(buf.as_ptr() as *const SocketFdInfoHead) };
    let kind = info.psi.soi_kind;
    if kind != SOCKINFO_IN && kind != SOCKINFO_TCP {
        return None;
    }
    let lport = u16::from_be((info.psi.insi_lport & 0xffff) as u16);
    Some((info.psi.soi_protocol, lport, info.psi.soi_so))
}

fn uid_of_pid(pid: i32) -> Option<u32> {
    let mut buf = vec![0u8; PROC_BSDINFO_SIZE as usize];
    let n = unsafe {
        proc_pidinfo(
            pid,
            PROC_PIDTBSDINFO,
            0,
            buf.as_mut_ptr() as *mut libc::c_void,
            PROC_BSDINFO_SIZE,
        )
    };
    if n != PROC_BSDINFO_SIZE {
        return None;
    }
    // SAFETY: the kernel wrote a full proc_bsdinfo; only its leading fields are read.
    let bi = unsafe { *(buf.as_ptr() as *const ProcBsdInfoHead) };
    Some(bi.pbi_uid)
}

fn all_pids() -> Vec<i32> {
    let need = unsafe { proc_listpids(PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0) };
    if need <= 0 {
        return Vec::new();
    }
    // Headroom: processes can appear between sizing and reading, and a full buffer would
    // silently truncate the list — losing exactly the newest process, which on this path is
    // the one most likely to be asked about.
    let cap = (need as usize / std::mem::size_of::<i32>()) + 64;
    let mut pids = vec![0i32; cap];
    let n = unsafe {
        proc_listpids(
            PROC_ALL_PIDS,
            0,
            pids.as_mut_ptr() as *mut libc::c_void,
            (cap * std::mem::size_of::<i32>()) as i32,
        )
    };
    if n <= 0 {
        return Vec::new();
    }
    pids.truncate(n as usize / std::mem::size_of::<i32>());
    pids.retain(|p| *p > 0);
    pids
}

/// Where an answer came from, so it can be confirmed rather than trusted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Owner {
    uid: u32,
    pid: i32,
    fd: i32,
    /// The kernel's handle for the socket this was read from.
    so: u64,
}

/// Lowest uid a sandbox can have. Mirrors `sandbox_ip`'s base; the sweep uses it to skip
/// everything else on the node, which is most of it.
const SANDBOX_UID_BASE: u32 = 21000;
const SANDBOX_UID_TOP: u32 = SANDBOX_UID_BASE + 255;

/// How long a port keeps pointing at the sandbox last seen holding it.
///
/// Covers the gap between a socket closing and its packet being read off the tunnel, which is
/// sub-millisecond; seconds of slack cost nothing because the entry is only ever consulted
/// for a port that currently has no owner at all.
const RECENT_TTL: Duration = Duration::from_secs(10);

/// Default gap between sweeps.
pub const SWEEP_INTERVAL: Duration = Duration::from_millis(200);

/// How long a "nobody owns this" answer is reused before being asked again.
///
/// Without it, every packet of an unattributable flow pays a **full** scan — the expensive
/// case, since a miss can only be established by looking at everything. A workload that sends
/// a burst and exits leaves those packets queued on the tunnel, and the forwarder would then
/// spend milliseconds per packet, one after another, on the single thread that carries every
/// sandbox's traffic. That is a stall the whole node feels, caused by one workload.
///
/// The cost of remembering is bounded and self-correcting: a port that gains an owner inside
/// the window is reported unowned until it expires, which drops those packets — and anything
/// that matters retries. One sweep interval is short enough that a real flow loses at most a
/// retry, and long enough that a burst costs one scan rather than thousands.
const MISS_TTL: Duration = SWEEP_INTERVAL;

/// Maps a flow to the uid that owns it, remembering answers across packets.
#[derive(Default)]
pub struct Attributor {
    cache: RwLock<HashMap<(u8, u16), Owner>>,
    /// Ports seen held by a sandbox, and when. Consulted only when nothing holds the port
    /// now — see the module header for why that makes it safe.
    recent: RwLock<HashMap<(u8, u16), (u32, Instant)>>,
    /// Ports recently established to have no owner, so a burst of unattributable packets
    /// costs one scan rather than one per packet. See [`MISS_TTL`].
    misses: RwLock<HashMap<(u8, u16), Instant>>,
    /// The last resort: pf remembers which rule created a flow's state, and that state
    /// outlives the socket. See [`crate::pfstate`].
    pf: crate::pfstate::PfState,
    sweeps: AtomicU64,
    scans: AtomicU64,
}

impl Attributor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record which sandbox holds which port right now.
    ///
    /// Enumerates processes, reads each one's uid first and skips it unless it is a sandbox —
    /// so the per-process fd walk, the expensive half, runs only for the few that matter.
    pub fn sweep(&self) {
        let mut seen: Vec<((u8, u16), u32)> = Vec::new();
        let mut fds = vec![ProcFdInfo::default(); 256];
        for pid in all_pids() {
            let Some(uid) = uid_of_pid(pid) else { continue };
            if !(SANDBOX_UID_BASE..=SANDBOX_UID_TOP).contains(&uid) {
                continue;
            }
            let cap_bytes = (fds.len() * std::mem::size_of::<ProcFdInfo>()) as i32;
            let n = unsafe {
                proc_pidinfo(
                    pid,
                    PROC_PIDLISTFDS,
                    0,
                    fds.as_mut_ptr() as *mut libc::c_void,
                    cap_bytes,
                )
            };
            if n <= 0 {
                continue;
            }
            let count = (n as usize / std::mem::size_of::<ProcFdInfo>()).min(fds.len());
            for fd in &fds[..count] {
                if fd.proc_fdtype != PROX_FDTYPE_SOCKET {
                    continue;
                }
                if let Some((proto, port, _)) = socket_at(pid, fd.proc_fd) {
                    if port != 0 {
                        seen.push(((proto as u8, port), uid));
                    }
                }
            }
        }
        let now = Instant::now();
        let mut recent = self.recent.write().unwrap();
        for (key, uid) in seen {
            recent.insert(key, (uid, now));
        }
        recent.retain(|_, (_, at)| now.duration_since(*at) < RECENT_TTL);
        drop(recent);
        self.sweeps.fetch_add(1, Ordering::Relaxed);
    }

    /// Run [`sweep`](Self::sweep) forever on its own thread.
    pub fn run_sweeper(self: std::sync::Arc<Self>, every: Duration) {
        std::thread::spawn(move || loop {
            self.sweep();
            std::thread::sleep(every);
        });
    }

    /// How many sweeps have completed. For tests and metrics.
    pub fn sweeps(&self) -> u64 {
        self.sweeps.load(Ordering::Relaxed)
    }

    /// The sandbox last seen holding this port, if the sighting is still fresh.
    fn recently_held_by(&self, proto: u8, lport: u16) -> Option<u32> {
        let recent = self.recent.read().unwrap();
        let (uid, at) = recent.get(&(proto, lport))?;
        (Instant::now().duration_since(*at) < RECENT_TTL).then_some(*uid)
    }

    /// The uid owning the socket with this protocol and local port, or `None` if no live
    /// socket has it.
    ///
    /// `None` is a real answer, not an error: nothing owns the port, so nothing can be said
    /// about the packet's origin and the caller should drop it rather than guess.
    pub fn owner_uid(&self, proto: u8, lport: u16) -> Option<u32> {
        if lport == 0 {
            return None;
        }
        if let Some(owner) = self.cached(proto, lport) {
            return Some(owner.uid);
        }
        // A recent, still-valid "nobody owns this" — skip the scan entirely.
        if let Some(at) = self.misses.read().unwrap().get(&(proto, lport)) {
            if Instant::now().duration_since(*at) < MISS_TTL {
                return None;
            }
        }
        self.scans.fetch_add(1, Ordering::Relaxed);
        if let Some(found) = self.scan(proto, lport) {
            self.cache.write().unwrap().insert((proto, lport), found);
            return Some(found.uid);
        }
        // Nothing holds the port now. Whatever was last seen on it is the only thing that
        // could have sent from it — see the module header. Not cached as a hit: there is no
        // socket to confirm such an entry against, and the sighting expires on its own.
        if let Some(uid) = self.recently_held_by(proto, lport) {
            return Some(uid);
        }
        let mut misses = self.misses.write().unwrap();
        let now = Instant::now();
        misses.retain(|_, at| now.duration_since(*at) < MISS_TTL);
        misses.insert((proto, lport), now);
        None
    }

    /// The same question with the whole flow available, which allows one more place to look.
    ///
    /// The socket is the better answer when it exists — it is current, and costs no process
    /// execution. pf's state table is consulted only once that has failed, and answers the
    /// case nothing else can: a workload that sent a datagram and exited, leaving no socket
    /// for any amount of polling to have caught.
    pub fn owner_uid_for(&self, flow: crate::pfstate::Flow) -> Option<u32> {
        if let Some(uid) = self.owner_uid(flow.proto, flow.sport) {
            return Some(uid);
        }
        self.pf.owner_uid(flow)
    }

    /// How many full scans have been performed. The number that matters for cost: everything
    /// else is a map lookup or one syscall.
    pub fn scans(&self) -> u64 {
        self.scans.load(Ordering::Relaxed)
    }

    /// A remembered answer, re-confirmed against the exact descriptor it came from.
    ///
    /// Confirmation is one syscall against one descriptor, not a scan. It fails when the
    /// process is gone, when it has closed that fd, or when the fd now refers to a different
    /// socket that merely reuses the port — the case that would otherwise misattribute one
    /// sandbox's traffic to another.
    fn cached(&self, proto: u8, lport: u16) -> Option<Owner> {
        let owner = *self.cache.read().unwrap().get(&(proto, lport))?;
        match socket_at(owner.pid, owner.fd) {
            Some((_, port, so)) if port == lport && so == owner.so => Some(owner),
            _ => {
                self.cache.write().unwrap().remove(&(proto, lport));
                None
            }
        }
    }

    fn scan(&self, proto: u8, lport: u16) -> Option<Owner> {
        let want_proto = proto as i32;
        let mut fds = vec![ProcFdInfo::default(); 256];
        for pid in all_pids() {
            loop {
                let cap_bytes = (fds.len() * std::mem::size_of::<ProcFdInfo>()) as i32;
                let n = unsafe {
                    proc_pidinfo(
                        pid,
                        PROC_PIDLISTFDS,
                        0,
                        fds.as_mut_ptr() as *mut libc::c_void,
                        cap_bytes,
                    )
                };
                if n <= 0 {
                    break;
                }
                // A returned length equal to the buffer means the list was truncated and the
                // socket being looked for may be in the part that was cut off. Grow and redo
                // this process rather than move on with a partial view of it.
                if n == cap_bytes {
                    fds.resize(fds.len() * 2, ProcFdInfo::default());
                    continue;
                }
                let count = n as usize / std::mem::size_of::<ProcFdInfo>();
                for fd in &fds[..count] {
                    if fd.proc_fdtype != PROX_FDTYPE_SOCKET {
                        continue;
                    }
                    match socket_at(pid, fd.proc_fd) {
                        Some((sock_proto, port, so))
                            if port == lport && sock_proto == want_proto =>
                        {
                            let uid = uid_of_pid(pid)?;
                            return Some(Owner {
                                uid,
                                pid,
                                fd: fd.proc_fd,
                                so,
                            });
                        }
                        _ => {}
                    }
                }
                break;
            }
        }
        None
    }

    /// How many flows are remembered. For metrics and tests.
    pub fn cached_flows(&self) -> usize {
        self.cache.read().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, UdpSocket};

    /// The structs above are hand-transcribed from a system header, so their correctness is
    /// asserted against the kernel rather than assumed: bind a socket to a port only this
    /// test knows, and require that the port and this process's uid come back out. Any
    /// offset drift moves `insi_lport` and this fails.
    #[test]
    fn layout_matches_the_kernel() {
        let me = unsafe { libc::getuid() };

        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let uport = udp.local_addr().unwrap().port();
        let a = Attributor::new();
        assert_eq!(
            a.owner_uid(IPPROTO_UDP, uport),
            Some(me),
            "UDP socket on port {uport} was not attributed to this process"
        );

        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let tport = tcp.local_addr().unwrap().port();
        assert_eq!(
            a.owner_uid(IPPROTO_TCP, tport),
            Some(me),
            "TCP socket on port {tport} was not attributed to this process"
        );
    }

    /// An unowned port must return `None`. This is the fail-closed half: a caller that
    /// cannot learn who sent a packet drops it, so a wrong answer here would be worse than
    /// no answer.
    #[test]
    fn unowned_port_is_not_attributed() {
        let a = Attributor::new();
        // Bind and drop, so the port is known to have had no owner at the moment it is asked
        // about — rather than picking a number and hoping.
        let port = {
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            s.local_addr().unwrap().port()
        };
        assert_eq!(a.owner_uid(IPPROTO_UDP, port), None);
        assert_eq!(a.owner_uid(IPPROTO_UDP, 0), None, "port 0 owns nothing");
    }

    /// The cache must not survive the socket it describes. Otherwise a recycled port would
    /// carry the previous owner's identity, which is exactly the misattribution that would
    /// let one sandbox's traffic leave under another's address.
    #[test]
    fn cache_does_not_outlive_its_socket() {
        let me = unsafe { libc::getuid() };
        let a = Attributor::new();
        let port = {
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            let p = s.local_addr().unwrap().port();
            assert_eq!(a.owner_uid(IPPROTO_UDP, p), Some(me));
            assert_eq!(a.cached_flows(), 1, "the answer should have been cached");
            p
        };
        assert_eq!(
            a.owner_uid(IPPROTO_UDP, port),
            None,
            "a closed socket's port must not still resolve to its owner"
        );
    }

    /// The sweep runs on a timer for the life of the agent, so its cost is a standing charge
    /// on every node and worth knowing rather than assuming. It reads each process's uid and
    /// only walks the descriptors of the few that are sandboxes, so the bill is set by how
    /// many processes exist, not by how many sockets they hold.
    ///
    /// The bound is deliberately loose — this runs on whatever a developer or CI happens to
    /// have running — and is here to catch a change that makes the sweep pathological, not to
    /// pin a number.
    #[test]
    fn a_sweep_is_cheap_enough_to_run_on_a_timer() {
        let a = Attributor::new();
        a.sweep(); // first one warms any lazily-sized buffers
        let start = std::time::Instant::now();
        const N: u32 = 5;
        for _ in 0..N {
            a.sweep();
        }
        let each = start.elapsed() / N;
        eprintln!(
            "sweep: {:.2} ms each, {:.1}% of a core at the {} ms interval",
            each.as_secs_f64() * 1e3,
            each.as_secs_f64() / SWEEP_INTERVAL.as_secs_f64() * 100.0,
            SWEEP_INTERVAL.as_millis()
        );
        assert!(
            a.sweeps() > N as u64,
            "every sweep should have been counted"
        );
        assert!(
            each < Duration::from_millis(100),
            "a sweep took {each:?}, which no timer interval would make affordable"
        );
    }

    /// A flow nobody owns must not cost a full scan per packet.
    ///
    /// This is the shape of a real stall rather than a micro-optimisation: a workload that
    /// sends a burst and exits leaves those packets queued on the tunnel, all unattributable,
    /// and the forwarder handles them one after another on the single thread carrying every
    /// sandbox's traffic. At milliseconds per scan that is seconds of stalled egress for the
    /// whole node, caused by one workload.
    #[test]
    fn repeated_misses_do_not_each_pay_for_a_scan() {
        let a = Attributor::new();
        let port = {
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            s.local_addr().unwrap().port()
        };
        for _ in 0..50 {
            assert_eq!(a.owner_uid(IPPROTO_UDP, port), None);
        }
        assert_eq!(
            a.scans(),
            1,
            "50 packets of one unattributable flow should cost a single scan"
        );
    }

    /// …but the answer must not be remembered forever, or a port that gains an owner would
    /// stay invisible.
    #[test]
    fn a_remembered_miss_expires() {
        let a = Attributor::new();
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = s.local_addr().unwrap().port();
        drop(s);
        assert_eq!(a.owner_uid(IPPROTO_UDP, port), None);
        assert_eq!(a.scans(), 1);
        std::thread::sleep(MISS_TTL + Duration::from_millis(50));
        // Whatever the answer now, it must have been re-established rather than reused.
        let _ = a.owner_uid(IPPROTO_UDP, port);
        assert_eq!(a.scans(), 2, "the remembered miss should have expired");
    }

    /// Protocol is part of the key: a UDP port must not be answered from a TCP socket that
    /// happens to hold the same number.
    #[test]
    fn protocol_is_part_of_the_key() {
        let me = unsafe { libc::getuid() };
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        let a = Attributor::new();
        assert_eq!(a.owner_uid(IPPROTO_TCP, port), Some(me));
        assert_eq!(
            a.owner_uid(IPPROTO_UDP, port),
            None,
            "the TCP socket on this port must not answer for UDP"
        );
    }
}
