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
//! **Peering is demand-driven.** Two maps, deliberately: a *directory* of every node's
//! endpoint (knowledge, kept in sync from the Node objects) and the *active* peer set —
//! the nodes this one is actually forwarding to. A `/24` is promoted from directory to
//! active the first time a packet is bound for it, and dropped again after
//! [`PEER_IDLE_SECS`] without traffic, so the active set tracks the **communication
//! graph** rather than fleet size.
//!
//! In this plain-UDP data plane a peer costs almost nothing — no handshake, no session, and
//! a single `/10` route covers the whole overlay (per-subnet routes would be thousands at
//! 5K nodes, which is why there are none). So the split earns little *today*; it earns its
//! keep the moment a peer carries state. Transport encryption is the case in point: a
//! handshake, session keys and rekeying per peer turn a full mesh into real N² cost, and
//! that is a property of *who you peer with*, which this decides. Doing it now keeps the
//! data path's shape honest and the later change to one layer.

use crate::utun::Utun;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

/// How long a peer stays in the active set after its last packet. Long enough that a
/// periodically-chatty pair (a health check, a slow poll) never thrashes, short enough
/// that a node which stops talking to a peer stops holding anything for it.
pub const PEER_IDLE_SECS: u64 = 300;

/// How often the idle sweep runs.
const SWEEP_SECS: u64 = 30;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A peer this node is actively forwarding to.
///
/// `last_used` is an atomic so the egress path can refresh it under a **read** lock: it is
/// touched once per packet, and taking the write lock there would serialize every packet
/// the node forwards behind a timestamp update.
struct Active {
    endpoint: SocketAddr,
    last_used: AtomicU64,
}

/// Has a peer gone idle? Pure, so the expiry rule is testable without waiting on a clock.
fn expired(last_used: u64, now: u64, idle_secs: u64) -> bool {
    now.saturating_sub(last_used) >= idle_secs
}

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

/// Parse the source IPv4 of a raw IP packet (bytes 12..16), if it looks like one.
fn source_of(pkt: &[u8]) -> Option<Ipv4Addr> {
    if pkt.len() >= 20 && pkt[0] >> 4 == 4 {
        Some(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]))
    } else {
        None
    }
}

/// Whether an ingress datagram should be injected into the utun. Two questions, and both
/// must hold. Pure.
///
/// **Is it for us?** The destination must be a local sandbox IP in this node's own `/24`.
/// A packet for any other subnet isn't ours to deliver, and dropping it stops the node
/// being used as an overlay reflector. Fails *open* when `my_net` is unknown, so a node
/// that couldn't parse its gateway still forwards.
///
/// **Is it from who it claims?** The source must lie in the `/24` of the peer the datagram
/// actually arrived from. Without this the overlay accepts any source address from any
/// sender, so anything able to send UDP to this port can forge a packet from *any* sandbox
/// in the cluster — and `NetworkPolicy` is enforced by pf matching exactly that source
/// address, so a forged one walks straight through an allow rule it was never granted.
///
/// **What this check cannot do is police a *local* sender.** It authenticates a datagram by
/// the `/24` of the peer it came from, so anything on this node that can reach the socket
/// satisfies it by construction and may forge any source in the node's own `/24` — i.e.
/// impersonate a co-located sandbox. No test here can close that; the socket is bound to
/// `0.0.0.0` and the check has no finer signal to use. It is closed one layer down instead,
/// by pf refusing sandbox uids access to this port (`crate::netpolicy::identity_rules`).
/// Worth stating plainly: the source check defends against a hostile *node*, and pf defends
/// against a hostile *workload*.
///
/// This one fails **closed**: an unrecognised sender is dropped. That is the whole point of
/// the check, and the cost is bounded — the directory refreshes every few seconds, so a
/// node that has only just joined is unknown for one refresh and TCP simply retries. (It
/// does assume a peer's traffic arrives from the address it advertised. A node whose
/// packets emerge from a *different* address than its `overlay_endpoint` — asymmetric
/// routing, or NAT rewriting the source — would be dropped; that is a deliberate trade for
/// a data-centre underlay, not a claim that it can never bite.)
fn accept_ingress(my_net: Option<u32>, sender_net: Option<u32>, pkt: &[u8]) -> bool {
    let for_us = match (my_net, dest_of(pkt)) {
        (Some(net), Some(dst)) => net24(dst) == net,
        (None, _) => true,
        (_, None) => false,
    };
    let from_them = match (sender_net, source_of(pkt)) {
        (Some(net), Some(src)) => net24(src) == net,
        _ => false,
    };
    for_us && from_them
}

/// Who this node knows about, and who it is actually forwarding to.
///
/// Split out from [`Overlay`] because the peering *policy* is the part worth testing and
/// `Overlay` cannot be built without a utun, which needs root — so a policy living there
/// would only ever be exercised on a privileged machine.
#[derive(Default)]
pub struct PeerSet {
    /// Every node's endpoint, keyed by its `/24`. Knowledge, not state: kept in sync from
    /// the Node objects and cheap to hold whole.
    directory: RwLock<BTreeMap<u32, SocketAddr>>,
    /// The peers actually in use — promoted from the directory on demand, dropped when
    /// idle. This is the set that would carry per-peer state.
    active: RwLock<BTreeMap<u32, Active>>,
    /// The inverse of `directory`: which node's `/24` a datagram arriving from a given
    /// address belongs to. Kept as an index rather than scanned, because ingress asks this
    /// question once per packet and the directory holds every node in the cluster.
    ///
    /// Keyed on the endpoint's **IP only**, not the port: a node sends from the same socket
    /// it publishes, so the port matches in the ordinary case, but matching on it too would
    /// make any port translation on the path look like a forgery.
    by_sender: RwLock<BTreeMap<std::net::IpAddr, u32>>,
}

impl PeerSet {
    /// Replace the directory (subnet CIDR -> endpoint).
    ///
    /// An active peer whose endpoint moved is updated in place; one whose node has left the
    /// directory entirely is dropped, so a decommissioned node stops being forwarded to
    /// without waiting for the idle sweep.
    pub fn set_directory(&self, nodes: BTreeMap<String, SocketAddr>) {
        let mut table = BTreeMap::new();
        for (cidr, ep) in nodes {
            if let Some(net) = cidr
                .strip_suffix("/24")
                .and_then(|b| b.parse::<Ipv4Addr>().ok())
            {
                table.insert(net24(net), ep);
            }
        }
        let mut active = self.active.write().unwrap();
        active.retain(|net, a| match table.get(net) {
            Some(ep) => {
                a.endpoint = *ep;
                true
            }
            None => false,
        });
        *self.by_sender.write().unwrap() = table.iter().map(|(net, ep)| (ep.ip(), *net)).collect();
        *self.directory.write().unwrap() = table;
    }

    /// The `/24` owned by the node that sent from `addr`, if we know of one. Ingress uses
    /// it to check a datagram's source against its sender.
    pub fn net_of_sender(&self, addr: std::net::SocketAddr) -> Option<u32> {
        self.by_sender.read().unwrap().get(&addr.ip()).copied()
    }

    /// The endpoint to forward a packet for `dst` to, promoting the peer on first use.
    ///
    /// The common case — an established peer — takes only a read lock and one atomic
    /// store; promotion (rare, once per new conversation) is the only path that writes.
    pub fn endpoint_for(&self, dst: Ipv4Addr) -> Option<SocketAddr> {
        self.endpoint_at(dst, now_secs())
    }

    /// [`endpoint_for`](Self::endpoint_for) with an explicit clock, so a test can age a
    /// peer without sleeping.
    pub fn endpoint_at(&self, dst: Ipv4Addr, now: u64) -> Option<SocketAddr> {
        let net = net24(dst);
        if let Some(a) = self.active.read().unwrap().get(&net) {
            a.last_used.store(now, Ordering::Relaxed);
            return Some(a.endpoint);
        }
        let endpoint = route(dst, &self.directory.read().unwrap())?;
        self.active.write().unwrap().entry(net).or_insert_with(|| {
            tracing::debug!(%endpoint, "overlay: peering on demand");
            Active {
                endpoint,
                last_used: AtomicU64::new(now),
            }
        });
        Some(endpoint)
    }

    /// Drop peers with no traffic for `idle_secs` as of `now`; returns how many went.
    pub fn sweep_idle_at(&self, now: u64, idle_secs: u64) -> usize {
        let mut active = self.active.write().unwrap();
        let before = active.len();
        active.retain(|_, a| !expired(a.last_used.load(Ordering::Relaxed), now, idle_secs));
        before - active.len()
    }

    /// How many peers this node is currently forwarding to.
    pub fn active_peers(&self) -> usize {
        self.active.read().unwrap().len()
    }
}

pub struct Overlay {
    utun: Arc<Utun>,
    udp: Arc<UdpSocket>,
    peers: Arc<PeerSet>,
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
            peers: Arc::new(PeerSet::default()),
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

    /// Replace the directory of node endpoints. No per-subnet routes — the single /10
    /// route (added in `new`) sends all overlay traffic to the utun, and the forwarder
    /// looks up the owning peer here.
    pub fn set_directory(&self, nodes: BTreeMap<String, SocketAddr>) {
        self.peers.set_directory(nodes);
    }

    /// Drop peers that have gone quiet; returns how many went.
    pub fn sweep_idle(&self) -> usize {
        self.peers.sweep_idle_at(now_secs(), PEER_IDLE_SECS)
    }

    /// How many peers this node is currently forwarding to.
    pub fn active_peers(&self) -> usize {
        self.peers.active_peers()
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
                            if let Some(ep) = egress.peers.endpoint_for(dst) {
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
            while let Ok((n, from)) = ingress.udp.recv_from(&mut buf) {
                // Deliver only what is both FOR us and FROM who it claims — see
                // `accept_ingress`. The sender's own subnet is what bounds which source
                // addresses it may speak for.
                let sender_net = ingress.peers.net_of_sender(from);
                if accept_ingress(ingress.my_net, sender_net, &buf[..n]) {
                    let _ = ingress.utun.send(&buf[..n]);
                }
            }
        });
        // Retire peers that have gone quiet, so the active set follows the communication
        // graph in both directions rather than only growing.
        let sweeper = self.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(SWEEP_SECS));
            let dropped = sweeper.sweep_idle();
            if dropped > 0 {
                tracing::debug!(
                    dropped,
                    active = sweeper.active_peers(),
                    "overlay: idle peers retired"
                );
            }
        });
    }
}

/// Build the DIRECTORY (subnet CIDR -> UDP endpoint) from the Node objects: every node
/// *other than us* that advertises a subnet + overlay endpoint. Knowing where a node is
/// costs nothing; `Overlay::peer_for` is what decides which of them this node actually
/// peers with, on demand.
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
            overlay.set_directory(peer_table(&list.items, &node));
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
    /// A minimal IPv4 packet from `src` to `dst`.
    fn ipv4(src: &str, dst: &str) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45; // version 4, IHL 5
        p[12..16].copy_from_slice(&src.parse::<Ipv4Addr>().unwrap().octets());
        p[16..20].copy_from_slice(&dst.parse::<Ipv4Addr>().unwrap().octets());
        p
    }
    fn net(s: &str) -> Option<u32> {
        Some(net24(s.parse().unwrap()))
    }

    #[test]
    fn ingress_only_delivers_packets_for_our_own_slash24() {
        let me = net("100.64.5.1"); // this node owns 100.64.5.0/24
        let peer = net("100.64.6.1"); // the datagram arrived from the node owning 100.64.6.0/24

        // For us, and from an address the sender is entitled to: delivered.
        assert!(accept_ingress(me, peer, &ipv4("100.64.6.9", "100.64.5.42")));
        // For another node's /24 — we must not relay or reflect it.
        assert!(!accept_ingress(
            me,
            peer,
            &ipv4("100.64.6.9", "100.64.7.42")
        ));
        assert!(!accept_ingress(me, peer, &ipv4("100.64.6.9", "10.0.0.1")));
        // Non-IPv4 / truncated: dropped, never injected raw.
        assert!(!accept_ingress(me, peer, &[0u8; 4]));
        assert!(!accept_ingress(me, peer, &[0u8; 20])); // version nibble 0, not 4
                                                        // The destination check fails OPEN when our own /24 is unknown…
        assert!(accept_ingress(
            None,
            peer,
            &ipv4("100.64.6.9", "100.64.7.42")
        ));
    }

    /// The source check: a sender may only speak for addresses in its OWN subnet.
    ///
    /// Without it, anything that can send UDP to this port can forge a packet from any
    /// sandbox in the cluster — and since `NetworkPolicy` is pf matching that source
    /// address, a forged one walks through an allow rule it was never granted.
    #[test]
    fn ingress_rejects_a_source_the_sender_has_no_right_to() {
        let me = net("100.64.5.1");
        let peer = net("100.64.6.1"); // the node that actually sent this datagram

        // Its own sandbox: fine.
        assert!(accept_ingress(me, peer, &ipv4("100.64.6.9", "100.64.5.42")));
        // Claiming to be a sandbox on a THIRD node: refused.
        assert!(
            !accept_ingress(me, peer, &ipv4("100.64.7.9", "100.64.5.42")),
            "a peer must not be able to forge another node's sandbox as the source"
        );
        // Claiming to be one of OUR OWN sandboxes — the most valuable forgery, since a
        // policy's allow-list is most likely to name something local.
        assert!(!accept_ingress(
            me,
            peer,
            &ipv4("100.64.5.7", "100.64.5.42")
        ));
        // An unrecognised sender is dropped: this check fails CLOSED, unlike the
        // destination one, because being unable to attribute a datagram is exactly the
        // case it exists to refuse.
        assert!(!accept_ingress(
            me,
            None,
            &ipv4("100.64.6.9", "100.64.5.42")
        ));
    }

    fn directory_of(entries: &[(&str, &str)]) -> BTreeMap<String, SocketAddr> {
        entries
            .iter()
            .map(|(cidr, ep)| (cidr.to_string(), ep.parse().unwrap()))
            .collect()
    }

    /// Knowing where 5000 nodes are must not mean *peering* with 5000 nodes: a node peers
    /// only with the subnets it actually sends to, and the rest stay directory entries.
    #[test]
    fn a_node_peers_only_with_the_subnets_it_sends_to() {
        let peers = PeerSet::default();
        peers.set_directory(directory_of(&[
            ("100.64.1.0/24", "10.0.0.1:9000"),
            ("100.64.2.0/24", "10.0.0.2:9000"),
            ("100.64.3.0/24", "10.0.0.3:9000"),
        ]));
        assert_eq!(
            peers.active_peers(),
            0,
            "a directory alone peers with nobody"
        );

        assert_eq!(
            peers.endpoint_for("100.64.2.7".parse().unwrap()),
            Some("10.0.0.2:9000".parse().unwrap())
        );
        assert_eq!(peers.active_peers(), 1, "only the subnet we talked to");

        // More traffic to the same peer doesn't add another, and an unknown subnet is
        // dropped rather than guessed at.
        peers.endpoint_for("100.64.2.99".parse().unwrap());
        assert_eq!(peers.active_peers(), 1);
        assert_eq!(peers.endpoint_for("100.64.9.1".parse().unwrap()), None);
        assert_eq!(peers.active_peers(), 1);
    }

    /// …and stops peering once the conversation ends, so the active set follows the graph
    /// down as well as up.
    #[test]
    fn an_idle_peer_is_retired_and_re_peers_on_the_next_packet() {
        let peers = PeerSet::default();
        peers.set_directory(directory_of(&[("100.64.1.0/24", "10.0.0.1:9000")]));
        let dst = "100.64.1.5".parse().unwrap();

        peers.endpoint_at(dst, 1_000);
        assert_eq!(peers.active_peers(), 1);
        // Still inside the idle window: kept.
        assert_eq!(peers.sweep_idle_at(1_200, 300), 0);
        assert_eq!(peers.active_peers(), 1);
        // Traffic refreshes it, so a chatty-but-slow pair never thrashes.
        peers.endpoint_at(dst, 1_250);
        assert_eq!(peers.sweep_idle_at(1_500, 300), 0, "refreshed at 1250");
        // Now genuinely quiet.
        assert_eq!(peers.sweep_idle_at(1_600, 300), 1);
        assert_eq!(peers.active_peers(), 0);
        // The directory still knows it, so the next packet simply re-peers.
        assert_eq!(
            peers.endpoint_at(dst, 1_700),
            Some("10.0.0.1:9000".parse().unwrap())
        );
        assert_eq!(peers.active_peers(), 1);
    }

    /// A node that moves (new endpoint) must be followed without waiting for the idle
    /// sweep; one that leaves the cluster must stop being forwarded to at once — a live
    /// peer entry pointing at a decommissioned address is a black hole.
    #[test]
    fn a_directory_update_repoints_or_drops_an_active_peer() {
        let peers = PeerSet::default();
        peers.set_directory(directory_of(&[
            ("100.64.1.0/24", "10.0.0.1:9000"),
            ("100.64.2.0/24", "10.0.0.2:9000"),
        ]));
        let one = "100.64.1.5".parse().unwrap();
        let two = "100.64.2.5".parse().unwrap();
        peers.endpoint_for(one);
        peers.endpoint_for(two);
        assert_eq!(peers.active_peers(), 2);

        // node 1 moved; node 2 is gone.
        peers.set_directory(directory_of(&[("100.64.1.0/24", "10.0.0.9:9000")]));
        assert_eq!(
            peers.endpoint_for(one),
            Some("10.0.0.9:9000".parse().unwrap()),
            "an active peer follows its node's new endpoint"
        );
        assert_eq!(peers.active_peers(), 1, "the departed node was dropped");
        assert_eq!(peers.endpoint_for(two), None);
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
