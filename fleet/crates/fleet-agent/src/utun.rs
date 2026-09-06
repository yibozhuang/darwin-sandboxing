// SPDX-License-Identifier: MIT

//! macOS `utun` device — the overlay's tunnel interface (docs/networking.md, "L1 · Reach").
//! Created from code via the kernel-control socket; carries IP packets, each framed
//! with a 4-byte protocol-family prefix (`htonl(AF_INET)`). Blocking `recv`/`send`;
//! the overlay forwarder drives it from dedicated threads. Dropping the `Utun` closes
//! the fd, which tears the interface down.

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Command;

const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control";

/// The overlay interface's MTU — what a sandbox may put in one packet.
///
/// It **must** be set, and set below the underlay's. A fresh utun defaults to 1500, the
/// same as a typical ethernet link, so a full-size packet from a sandbox becomes 1500 + 28
/// bytes of IPv4/UDP encapsulation on the wire: over the underlay's MTU, so every one of
/// them fragments (or is dropped outright if something on the path sets DF). Leaving the
/// default is a quiet tax on exactly the traffic that matters — the big transfers.
///
/// 1400 rather than the arithmetic maximum of 1472 (1500 − 20 − 8): the spare 72 bytes
/// cover an underlay that is itself tunnelled (a VPN between racks is not exotic) and leave
/// room for per-datagram overhead if the overlay ever authenticates or encrypts, so turning
/// that on later is not silently a re-fragmentation.
const MTU: u32 = 1400;

pub struct Utun {
    fd: OwnedFd,
    name: String,
}

/// Mark `fd` close-on-exec.
///
/// Anything the agent creates with a raw `libc::socket` needs this: macOS leaves FD_CLOEXEC
/// clear, and every layer below inherits open descriptors across `exec`, so a missed one
/// ends up inside sandboxed workloads. Read-modify-write rather than a bare `F_SETFD`, so
/// no other descriptor flag is clobbered on the way.
fn set_cloexec(fd: std::os::fd::RawFd) -> io::Result<()> {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

impl Utun {
    /// Create a new utun interface (kernel picks the number).
    pub fn create() -> io::Result<Self> {
        unsafe {
            let raw = libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL);
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = OwnedFd::from_raw_fd(raw);
            // **Before anything can fork.** A raw `socket()` leaves FD_CLOEXEC clear on
            // macOS, and nothing downstream closes inherited descriptors — not the agent's
            // `Command`, not the runtime's fork+exec. So without this the tunnel lands in
            // every sandbox on the node, where `read` is every packet the overlay carries
            // for every sandbox and `write` injects one with whatever source it likes.
            // That would sit underneath the per-sandbox address, the pf identity rules and
            // NetworkPolicy alike, and make all of them decoration. Verified inherited: an
            // fd left in this state reaches the workload through the whole chain.
            set_cloexec(fd.as_raw_fd())?;

            let mut info: libc::ctl_info = std::mem::zeroed();
            for (i, b) in UTUN_CONTROL_NAME.iter().enumerate() {
                info.ctl_name[i] = *b as libc::c_char;
            }
            if libc::ioctl(fd.as_raw_fd(), libc::CTLIOCGINFO, &mut info) < 0 {
                return Err(io::Error::last_os_error());
            }

            let addr = libc::sockaddr_ctl {
                sc_len: std::mem::size_of::<libc::sockaddr_ctl>() as u8,
                sc_family: libc::AF_SYSTEM as u8,
                ss_sysaddr: libc::AF_SYS_CONTROL as u16,
                sc_id: info.ctl_id,
                sc_unit: 0, // auto-assign the utun number
                sc_reserved: [0; 5],
            };
            if libc::connect(
                fd.as_raw_fd(),
                &addr as *const libc::sockaddr_ctl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }

            let mut name = [0u8; libc::IFNAMSIZ + 1];
            let mut len = name.len() as libc::socklen_t;
            if libc::getsockopt(
                fd.as_raw_fd(),
                libc::SYSPROTO_CONTROL,
                libc::UTUN_OPT_IFNAME,
                name.as_mut_ptr() as *mut libc::c_void,
                &mut len,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            let name = CStr::from_ptr(name.as_ptr() as *const libc::c_char)
                .to_string_lossy()
                .into_owned();
            Ok(Utun { fd, name })
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Read one IP packet into `buf` (the 4-byte protocol prefix is stripped).
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut framed = [0u8; 2048];
        let n = unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                framed.as_mut_ptr() as *mut libc::c_void,
                framed.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = n as usize;
        if n < 4 {
            return Ok(0);
        }
        let plen = (n - 4).min(buf.len());
        buf[..plen].copy_from_slice(&framed[4..4 + plen]);
        Ok(plen)
    }

    /// Write one IP packet (prepends the 4-byte `AF_INET` protocol prefix).
    pub fn send(&self, packet: &[u8]) -> io::Result<()> {
        let mut framed = Vec::with_capacity(packet.len() + 4);
        framed.extend_from_slice(&(libc::AF_INET as u32).to_be_bytes());
        framed.extend_from_slice(packet);
        let n = unsafe {
            libc::write(
                self.fd.as_raw_fd(),
                framed.as_ptr() as *const libc::c_void,
                framed.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Bring the interface up with `ip` as its address and `/24` netmask (the node's
    /// own subnet gateway). Best-effort; needs root.
    pub fn set_addr(&self, ip: &str) -> io::Result<()> {
        run(&[
            "ifconfig",
            &self.name,
            ip,
            ip,
            "netmask",
            "255.255.255.0",
            "mtu",
            &MTU.to_string(),
            "up",
        ])
    }

    /// Route a peer node's subnet through this interface (so egress to it is captured).
    pub fn add_route(&self, cidr: &str) -> io::Result<()> {
        // Replace any existing route for this block so it always targets THIS interface. After an
        // agent restart the kernel hands out a fresh utun number, but the old `/10` route lingers
        // pointing at the previous (now-dead) utun — a plain `route add` fails ("already in
        // table") and leaves overlay egress black-holed. `route change` alone won't create a
        // missing route, so delete-then-add is the reliable idiom.
        let _ = run(&["route", "-qn", "delete", "-net", cidr]);
        run(&[
            "route",
            "-qn",
            "add",
            "-net",
            cidr,
            "-interface",
            &self.name,
        ])
    }

    /// Alias an additional address on the interface (a local sandbox IP).
    pub fn add_alias(&self, ip: &str) -> io::Result<()> {
        run(&["ifconfig", &self.name, "alias", ip, ip])
    }
}

fn run(args: &[&str]) -> io::Result<()> {
    let status = Command::new(args[0])
        .args(&args[1..])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("{} failed", args.join(" "))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    /// A raw `libc::socket` starts with FD_CLOEXEC **clear** on macOS, and [`set_cloexec`] is
    /// what fixes that. Pinned on an ordinary socket so it runs without root — the tunnel
    /// itself needs privileges, but the flag handling is the part that can regress.
    #[test]
    fn set_cloexec_marks_a_raw_socket() {
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
            assert!(fd >= 0, "socket: {}", io::Error::last_os_error());
            let before = libc::fcntl(fd, libc::F_GETFD);
            assert_eq!(
                before & libc::FD_CLOEXEC,
                0,
                "a raw socket is expected to start WITHOUT close-on-exec; if macOS changed \
                 this, the reason set_cloexec exists has changed too"
            );
            set_cloexec(fd).expect("set_cloexec");
            let after = libc::fcntl(fd, libc::F_GETFD);
            assert_ne!(after & libc::FD_CLOEXEC, 0, "close-on-exec must be set");
            libc::close(fd);
        }
    }

    /// **The tunnel must never reach a workload.**
    ///
    /// The agent spawns sandboxes with fork+exec and nothing in that path closes inherited
    /// descriptors, so a utun fd without close-on-exec lands inside every sandbox on the
    /// node — where reading it yields every packet the overlay carries and writing it
    /// injects one with any source address, underneath the per-sandbox address, the pf
    /// identity rules and NetworkPolicy alike.
    ///
    /// Needs root (creating a utun is privileged), so it is `#[ignore]` by default:
    ///   sudo -E cargo test -p fleet-agent utun -- --ignored
    #[test]
    #[ignore = "needs root; run: sudo -E cargo test -p fleet-agent utun -- --ignored"]
    fn the_tunnel_is_close_on_exec() {
        let Ok(t) = Utun::create() else {
            eprintln!("skipping: could not create a utun (needs root)");
            return;
        };
        let flags = unsafe { libc::fcntl(t.fd.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0, "F_GETFD: {}", io::Error::last_os_error());
        assert_ne!(
            flags & libc::FD_CLOEXEC,
            0,
            "the utun fd would be inherited by every sandbox this agent starts"
        );
    }
}
