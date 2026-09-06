// SPDX-License-Identifier: MIT

//! Root-gated: does a datagram from a peer node actually reach the local sandbox socket?
//!
//! The egress half of the overlay is covered by `overlay.rs` (a packet routed out the utun is
//! picked up and UDP-sent to the owning peer). This is the other half, and it is the one that
//! has only ever been argued rather than observed: a datagram arrives from a peer, is checked
//! by `accept_ingress`, is written into the utun, and the kernel is expected to deliver it to
//! whichever local socket holds that address and port.
//!
//! That last step is an assumption about the kernel, not about this code, which is exactly
//! why it is worth pinning: sandbox addresses are aliased on **lo0**, while the packet arrives
//! on the **utun**, and a packet delivered to an address that lives on a different interface
//! than the one it arrived on is not something to take for granted.
//!
//! Needs root (utun + aliases). #[ignore] by default; run with:
//!   sudo -E cargo test -p fleet-agent --test overlay_ingress -- --ignored

use fleet_agent::overlay::Overlay;
use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

const GATEWAY: &str = "100.64.242.1";
const SANDBOX: &str = "100.64.242.7"; // a local sandbox address, aliased on lo0
const PEER_NET: &str = "100.64.243.0/24";
const PEER_SRC: &str = "100.64.243.9"; // the remote sandbox the datagram claims to be from
const PEER_EP: &str = "127.0.0.2"; // the peer node's endpoint address
const APP_PORT: u16 = 18344;

mod common;

fn is_root() -> bool {
    unsafe { libc::getuid() == 0 }
}

fn ifconfig(args: &[&str]) {
    let _ = Command::new("ifconfig").args(args).status();
}

/// A minimal IPv4/UDP packet with a correct header checksum (the kernel checks it; the UDP
/// checksum is left zero, which is legal over IPv4).
fn udp_packet(src: &str, dst: &str, sport: u16, dport: u16, body: &[u8]) -> Vec<u8> {
    let udp_len = 8 + body.len();
    let total = 20 + udp_len;
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17; // UDP
    p[12..16].copy_from_slice(&src.parse::<std::net::Ipv4Addr>().unwrap().octets());
    p[16..20].copy_from_slice(&dst.parse::<std::net::Ipv4Addr>().unwrap().octets());
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < 20 {
        sum += u16::from_be_bytes([p[i], p[i + 1]]) as u32;
        i += 2;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    p[28..].copy_from_slice(body);
    p
}

#[test]
#[ignore = "needs root; run: sudo -E cargo test -p fleet-agent --test overlay_ingress -- --ignored"]
fn a_datagram_from_a_peer_reaches_the_local_sandbox_socket() {
    if !is_root() {
        eprintln!("skipping: not root");
        return;
    }
    // Shared with the sibling overlay test binaries, which cargo runs concurrently.
    let _serial = common::lock_overlay();
    if common::overlay_route_taken() {
        eprintln!("skipping: something already owns the overlay route (a running agent?)");
        return;
    }

    // The sandbox address lives on lo0, which is where the agent puts it.
    ifconfig(&["lo0", "alias", SANDBOX, "up"]);
    // …and an address to play the peer node's endpoint, so the datagram arrives from
    // somewhere the directory recognises rather than from 127.0.0.1.
    ifconfig(&["lo0", "alias", PEER_EP, "up"]);

    let overlay = Arc::new(Overlay::new(GATEWAY, 0).expect("overlay"));
    let _route = common::OverlayRoute(overlay.utun_name().to_string());
    let mut dir = BTreeMap::new();
    // The peer's /24 is reachable at PEER_EP; the port is irrelevant for ingress, which
    // matches on the sender's address only.
    dir.insert(
        PEER_NET.to_string(),
        format!("{PEER_EP}:9999").parse::<SocketAddr>().unwrap(),
    );
    overlay.set_directory(dir);
    let overlay_port = overlay.port();
    overlay.clone().run();
    std::thread::sleep(Duration::from_millis(400));

    // The "app": bound exactly as a sandbox's would be, on the address the agent aliased.
    let app = UdpSocket::bind((SANDBOX, APP_PORT)).expect("bind the sandbox address");
    app.set_read_timeout(Some(Duration::from_secs(4))).unwrap();

    // The peer node sends the encapsulated packet from its own endpoint address.
    let peer = UdpSocket::bind((PEER_EP, 0)).expect("bind the peer endpoint");
    let pkt = udp_packet(PEER_SRC, SANDBOX, 5555, APP_PORT, b"from-a-peer");
    peer.send_to(&pkt, ("127.0.0.1", overlay_port))
        .expect("send to the overlay port");

    let mut buf = [0u8; 256];
    let got = app.recv_from(&mut buf);

    ifconfig(&["lo0", "-alias", SANDBOX]);
    ifconfig(&["lo0", "-alias", PEER_EP]);

    let (n, from) = got.expect(
        "nothing reached the sandbox socket. The datagram was accepted and written into the \
         utun, so this is the kernel declining to deliver a packet that arrived on the tunnel \
         to an address aliased on lo0 — which is where the agent puts sandbox addresses.",
    );
    assert_eq!(&buf[..n], b"from-a-peer");
    assert_eq!(
        from.ip().to_string(),
        PEER_SRC,
        "the app must see the remote sandbox's address as the source"
    );
}
