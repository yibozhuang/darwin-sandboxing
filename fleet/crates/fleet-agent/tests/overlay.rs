//! Root-gated test for the overlay egress path (networking step 3b): a packet a
//! sandbox sends to a remote node's /24 is routed out the utun, picked up by the
//! forwarder, and UDP-delivered to the peer that owns that /24. The peer here is a
//! local UDP listener, so the whole utun -> forwarder -> UDP hop runs on one box.
//! (The two-host UDP leg + ingress delivery are validated separately; see
//! docs/networking.md, "L1 · Reach", for the model.)
//!
//! Needs root. #[ignore] by default; run with:
//!   sudo -E cargo test -p fleet-agent --test overlay -- --ignored

use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

mod common;

fn is_root() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

#[test]
#[ignore = "needs root; run: sudo -E cargo test -p fleet-agent --test overlay -- --ignored"]
fn egress_packet_is_forwarded_to_the_owning_peer() {
    if !is_root() {
        eprintln!("skipping overlay test: not root");
        return;
    }
    // The overlay block is one machine-wide route, shared with the sibling overlay test
    // binaries that cargo runs concurrently.
    let _serial = common::lock_overlay();
    if common::overlay_route_taken() {
        eprintln!("skipping: something already owns the overlay route (a running agent?)");
        return;
    }
    // Stand-in "peer node": a local UDP listener that receives the encapsulated packet.
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let peer_ep: SocketAddr = peer.local_addr().unwrap();

    // Our overlay: utun gateway 100.64.250.1, with 100.64.251.0/24 -> the peer in the
    // directory. Peering itself is on demand, so nothing is peered until traffic flows.
    let overlay = Arc::new(fleet_agent::overlay::Overlay::new("100.64.250.1", 0).expect("overlay"));
    let mut nodes = BTreeMap::new();
    nodes.insert("100.64.251.0/24".to_string(), peer_ep);
    overlay.set_directory(nodes);
    assert_eq!(
        overlay.active_peers(),
        0,
        "a directory entry is not a peer until something sends to it"
    );
    overlay.clone().run();

    // A "sandbox" sends to an IP in the remote /24 -> routed out the utun -> forwarded.
    //
    // The socket is held open until the packet has been received, and that is load-bearing
    // rather than tidiness: egress attributes a packet to its sender by looking up the socket
    // that owns the source port, and a socket closed the instant after `send_to` is gone
    // before the forwarder reads the packet. See `overlay::Attribution` — an unattributable
    // packet is dropped by default.
    let sender = UdpSocket::bind("0.0.0.0:0").unwrap();
    std::thread::sleep(Duration::from_millis(400));
    sender
        .send_to(b"hello-across-nodes", "100.64.251.42:7777")
        .unwrap();

    let mut buf = [0u8; 2048];
    let (n, _) = peer
        .recv_from(&mut buf)
        .expect("peer should receive the forwarded packet");
    // The payload is the raw IP packet; dest 100.64.251.42 at bytes 16..20, UDP proto.
    assert!(n >= 20, "got {n} bytes");
    assert_eq!(buf[0] >> 4, 4, "IPv4");
    assert_eq!(buf[9], 17, "UDP");
    assert_eq!(
        &buf[16..20],
        &[100, 64, 251, 42],
        "dest 100.64.251.42 forwarded to its peer"
    );
    // …and forwarding is exactly what created the peering.
    assert_eq!(
        overlay.active_peers(),
        1,
        "the packet promoted its destination from directory to peer"
    );

    // The route outlives the utun it points at, so give it back before releasing the lock.
    common::release_overlay_route();
}
