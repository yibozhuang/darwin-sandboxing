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

pub struct Utun {
    fd: OwnedFd,
    name: String,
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
