// SPDX-License-Identifier: MIT

//! Root-gated test for the Rust utun device (networking step 3a). Creates a utun,
//! assigns a subnet, routes a peer subnet to it, and confirms a packet the kernel
//! routes out the utun is captured off the device — the overlay's egress primitive.
//!
//! Needs root (utun create + ifconfig + route). #[ignore] by default; run with:
//!   sudo -E cargo test -p fleet-agent --test utun -- --ignored

use fleet_agent::utun::Utun;
use std::net::UdpSocket;

fn is_root() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

#[test]
#[ignore = "needs root; run: sudo -E cargo test -p fleet-agent --test utun -- --ignored"]
fn utun_creates_and_captures_egress() {
    if !is_root() {
        eprintln!("skipping utun test: not root");
        return;
    }
    let tun = Utun::create().expect("create utun");
    assert!(tun.name().starts_with("utun"), "got {}", tun.name());
    tun.set_addr("100.64.250.1").expect("assign address");
    tun.add_route("100.64.251.0/24").expect("route peer subnet");

    // Send a UDP packet to an IP in the routed (remote) subnet, from another thread.
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(300));
        let s = UdpSocket::bind("0.0.0.0:0").unwrap();
        let _ = s.send_to(b"egress-probe", "100.64.251.42:1234");
    });

    // Read the packet the kernel routes out the utun.
    let mut buf = [0u8; 2048];
    let n = tun.recv(&mut buf).expect("recv off utun");
    assert!(n >= 20, "expected an IP packet, got {n} bytes");
    // IPv4 header: version 4, protocol UDP (17) at offset 9, dest IP at offset 16..20.
    assert_eq!(buf[0] >> 4, 4, "IPv4");
    assert_eq!(buf[9], 17, "UDP");
    assert_eq!(&buf[16..20], &[100, 64, 251, 42], "dest 100.64.251.42");
}
