//! The overlay data plane (docs/networking.md, "L1 · Reach"). Carries cross-node sandbox
//! traffic over plain UDP. There is **no transport encryption** — the overlay must run on a
//! trusted network (see docs/networking.md "Encryption"); a future design would wrap this
//! same utun data path with an encrypt step.
//!
//! - egress: read an IP packet the kernel routed out the utun (a sandbox → a remote
//!   node's `/24`), find the peer that owns that `/24`, UDP-send it there.
//! - ingress: recv a UDP datagram from a peer, write the IP packet into the utun; the
//!   kernel delivers it to the local sandbox socket bound on the dest IP.
//!
//! Intra-node traffic never reaches here (same-`/24` dests are delivered locally).
//!
//! The peer table maps a `/24` network to that node's UDP endpoint; it's kept in sync
//! from the Node objects (CP-mediated). Demand-peering (only peer with nodes we talk
//! to) refines this in step 3c; for now a node peers with every other node.

use crate::utun::Utun;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, RwLock};

/// The `/24` network of an IPv4 address, as a `u32` key (`a.b.c.0`).
fn net24(ip: Ipv4Addr) -> u32 {
    u32::from(ip) & 0xffff_ff00
}

/// Which peer endpoint carries a packet for `dst`. Pure — unit-tested.
fn route(dst: Ipv4Addr, peers: &BTreeMap<u32, SocketAddr>) -> Option<SocketAddr> {
    peers.get(&net24(dst)).copied()
}

/// Parse the destination IPv4 of a raw IP packet (bytes 16..20), if it looks like one.
fn dest_of(pkt: &[u8]) -> Option<Ipv4Addr> {
    if pkt.len() >= 20 && pkt[0] >> 4 == 4 {
        Some(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]))
    } else {
        None
    }
}

/// Whether an ingress datagram should be injected into the utun: only if it's destined for a
/// local sandbox IP in this node's own `/24`. Fails open (`true`) when `my_net` is unknown so
/// a node that couldn't parse its gateway still forwards; drops unparseable packets. Pure.
fn should_deliver(my_net: Option<u32>, pkt: &[u8]) -> bool {
    match (my_net, dest_of(pkt)) {
        (Some(net), Some(dst)) => net24(dst) == net,
        (None, _) => true,
        (_, None) => false,
    }
}

pub struct Overlay {
    utun: Arc<Utun>,
    udp: Arc<UdpSocket>,
    peers: Arc<RwLock<BTreeMap<u32, SocketAddr>>>,
    /// This node's own `/24` (from its gateway IP), or `None` if it couldn't be parsed. A
    /// legitimate ingress packet is destined for a local sandbox IP in this `/24`; anything
    /// else is not ours to deliver. Used to drop misrouted/spoofed datagrams at ingress so
    /// the node can't be turned into an overlay reflector/relay (see docs/networking.md).
    my_net: Option<u32>,
}

impl Overlay {
    /// Create the overlay: a utun brought up as `gateway_ip` (the node's `/24`) and a
    /// UDP socket bound on `port` (0 = ephemeral). Needs root (utun + ifconfig).
    pub fn new(gateway_ip: &str, port: u16) -> std::io::Result<Self> {
        let utun = Utun::create()?;
        utun.set_addr(gateway_ip)?;
        // One route for the whole overlay block -> the utun. The forwarder then does
        // the per-destination peer lookup, so there are no per-subnet routes (which
        // would be thousands at 5K nodes). Local sandbox IPs (lo0 /32) stay local.
        let _ = utun.add_route("100.64.0.0/10");
        let udp = UdpSocket::bind(("0.0.0.0", port))?;
        // The gateway IP carries the node's `/24`; if it doesn't parse, fail open (no ingress
        // filtering) rather than black-hole traffic.
        let my_net = gateway_ip
            .split('/')
            .next()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
            .map(net24);
        Ok(Overlay {
            utun: Arc::new(utun),
            udp: Arc::new(udp),
            peers: Arc::new(RwLock::new(BTreeMap::new())),
            my_net,
        })
    }

    /// The UDP port peers reach this node on (this node's overlay endpoint).
    pub fn port(&self) -> u16 {
        self.udp.local_addr().map(|a| a.port()).unwrap_or(0)
    }

    pub fn utun_name(&self) -> &str {
        self.utun.name()
    }

    /// Replace the peer table (subnet CIDR -> endpoint). No per-subnet routes — the
    /// single /10 route (added in `new`) sends all overlay traffic to the utun, and
    /// the forwarder looks up the owning peer here.
    pub fn set_peers(&self, peers: BTreeMap<String, SocketAddr>) {
        let mut table = BTreeMap::new();
        for (cidr, ep) in peers {
            if let Some(net) = cidr
                .strip_suffix("/24")
                .and_then(|b| b.parse::<Ipv4Addr>().ok())
            {
                table.insert(net24(net), ep);
            }
        }
        *self.peers.write().unwrap() = table;
    }

    /// Spawn the two forwarding loops (egress utun->UDP, ingress UDP->utun).
    pub fn run(self: Arc<Self>) {
        let egress = self.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            loop {
                match egress.utun.recv(&mut buf) {
                    Ok(n) if n >= 20 => {
                        if let Some(dst) = dest_of(&buf[..n]) {
                            if let Some(ep) = route(dst, &egress.peers.read().unwrap()) {
                                let _ = egress.udp.send_to(&buf[..n], ep);
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        });
        let ingress = self.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while let Ok((n, _from)) = ingress.udp.recv_from(&mut buf) {
                // Only inject a datagram destined for one of *our* local sandbox IPs (this
                // node's `/24`). A packet for any other subnet isn't ours to deliver —
                // dropping it stops a spoofed/misrouted datagram from using this node as an
                // overlay reflector/relay. Fail open if we couldn't determine our `/24`.
                if should_deliver(ingress.my_net, &buf[..n]) {
                    let _ = ingress.utun.send(&buf[..n]);
                }
            }
        });
    }
}

/// Build the peer table (subnet CIDR -> UDP endpoint) from the Node objects: every
/// node *other than us* that advertises a subnet + overlay endpoint. This is the
/// all-peers table; demand-peering (step 3c) filters it to nodes we actually talk to.
pub fn peer_table(nodes: &[fleet_api::Object], my_name: &str) -> BTreeMap<String, SocketAddr> {
    let mut peers = BTreeMap::new();
    for n in nodes {
        if n.metadata.name == my_name {
            continue;
        }
        let subnet = n.status.get("subnet").and_then(|v| v.as_str());
        let endpoint = n
            .status
            .get("overlay_endpoint")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<SocketAddr>().ok());
        if let (Some(subnet), Some(ep)) = (subnet, endpoint) {
            peers.insert(subnet.to_string(), ep);
        }
    }
    peers
}

/// Bring up this node's overlay and keep its peer table in sync: wait for the CP to
/// assign our subnet, create the utun + UDP socket, publish our endpoint on our Node,
/// then resync peers from the Node list. Needs root; logs + returns on failure.
pub async fn run_overlay(store: Arc<dyn fleet_api::Store>, node: String, advertise: String) {
    use std::time::Duration;
    // Wait for our /24 to be assigned.
    let subnet = loop {
        if let Ok(n) = store.get("Node", "default", &node).await {
            if let Some(s) = n.status.get("subnet").and_then(|v| v.as_str()) {
                break s.to_string();
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    let gateway = subnet
        .strip_suffix(".0/24")
        .map(|b| format!("{b}.1"))
        .unwrap_or_default();

    let overlay = match Overlay::new(&gateway, 0) {
        Ok(o) => Arc::new(o),
        Err(e) => {
            tracing::error!("overlay disabled: {e} (needs root)");
            return;
        }
    };
    let endpoint = format!("{advertise}:{}", overlay.port());
    tracing::info!(utun = overlay.utun_name(), %endpoint, "overlay up");

    // Publish our endpoint so peers can reach us.
    if let Ok(mut n) = store.get("Node", "default", &node).await {
        n.status["overlay_endpoint"] = serde_json::json!(endpoint);
        let _ = store.update(n).await;
    }
    overlay.clone().run();

    // Resync the peer table from the Node list.
    loop {
        if let Ok(list) = store.list("Node", None).await {
            overlay.set_peers(peer_table(&list.items, &node));
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_by_slash24() {
        let mut peers = BTreeMap::new();
        let ep5: SocketAddr = "10.0.0.5:9000".parse().unwrap();
        let ep7: SocketAddr = "10.0.0.7:9000".parse().unwrap();
        peers.insert(net24("100.64.5.0".parse().unwrap()), ep5);
        peers.insert(net24("100.64.7.0".parse().unwrap()), ep7);

        // any host in a peer's /24 routes to that peer
        assert_eq!(route("100.64.5.42".parse().unwrap(), &peers), Some(ep5));
        assert_eq!(route("100.64.7.9".parse().unwrap(), &peers), Some(ep7));
        // an unknown subnet has no peer (dropped)
        assert_eq!(route("100.64.9.1".parse().unwrap(), &peers), None);
    }

    /// A minimal IPv4 packet header (20 bytes) with the given destination address.
    fn ipv4_to(dst: Ipv4Addr) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45; // version 4, IHL 5
        p[16..20].copy_from_slice(&dst.octets());
        p
    }

    #[test]
    fn ingress_only_delivers_packets_for_our_own_slash24() {
        let my_net = Some(net24("100.64.5.1".parse().unwrap())); // this node owns 100.64.5.0/24
                                                                 // A packet for a local sandbox in our /24 is delivered.
        assert!(should_deliver(
            my_net,
            &ipv4_to("100.64.5.42".parse().unwrap())
        ));
        // A packet for another node's /24 is dropped — we must not relay/reflect it.
        assert!(!should_deliver(
            my_net,
            &ipv4_to("100.64.6.42".parse().unwrap())
        ));
        assert!(!should_deliver(
            my_net,
            &ipv4_to("10.0.0.1".parse().unwrap())
        ));
        // A non-IPv4 / truncated datagram is dropped, never injected raw.
        assert!(!should_deliver(my_net, &[0u8; 4]));
        assert!(!should_deliver(my_net, &[0u8; 20])); // version nibble 0, not 4
                                                      // Fail open when the node's /24 is unknown (couldn't parse its gateway).
        assert!(should_deliver(
            None,
            &ipv4_to("100.64.6.42".parse().unwrap())
        ));
    }

    #[test]
    fn peer_table_excludes_self_and_incomplete_nodes() {
        use fleet_api::Object;
        let mut a = Object::new("Node", "a");
        a.status =
            serde_json::json!({ "subnet": "100.64.0.0/24", "overlay_endpoint": "10.0.0.1:9000" });
        let mut b = Object::new("Node", "b");
        b.status =
            serde_json::json!({ "subnet": "100.64.1.0/24", "overlay_endpoint": "10.0.0.2:9000" });
        let mut c = Object::new("Node", "c"); // no endpoint yet -> excluded
        c.status = serde_json::json!({ "subnet": "100.64.2.0/24" });

        let peers = peer_table(&[a, b, c], "a"); // from a's perspective
        assert_eq!(peers.len(), 1, "only b (self excluded, c incomplete)");
        assert_eq!(
            peers.get("100.64.1.0/24"),
            Some(&"10.0.0.2:9000".parse().unwrap())
        );
    }

    #[test]
    fn parses_ipv4_dest() {
        // minimal IPv4 header, dest = 100.64.5.42 at bytes 16..20
        let mut pkt = [0u8; 20];
        pkt[0] = 0x45;
        pkt[16..20].copy_from_slice(&[100, 64, 5, 42]);
        assert_eq!(dest_of(&pkt), Some(Ipv4Addr::new(100, 64, 5, 42)));
        assert_eq!(dest_of(&[0u8; 10]), None); // too short
    }
}
