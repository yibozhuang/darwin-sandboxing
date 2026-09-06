// SPDX-License-Identifier: MIT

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
use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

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

/// What to do with an egress packet that carries no sandbox identity.
///
/// Such a packet is anonymous: it left the workload under the node's gateway address, so the
/// node receiving it cannot tell which sandbox sent it, and every `NetworkPolicy` rule — all
/// of which match on a source address — has nothing to match.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Attribution {
    /// Identify the sender and stamp its address on; drop the packet if it cannot be
    /// identified. The default, because an unattributable packet is one whose sender the
    /// node cannot vouch for, and forwarding it asks a peer to trust what this node could
    /// not establish.
    #[default]
    Enforce,
    /// Identify and stamp where possible, but forward unchanged rather than drop. Weaker:
    /// anonymous traffic still leaves, and any policy naming a source will deny it at the far
    /// end. For operators who would rather degrade identity than lose a flow.
    BestEffort,
    /// Leave every packet alone.
    Off,
}

impl Attribution {
    /// Read the mode from the environment. Anything unrecognised falls back to the default
    /// rather than being reported — a typo in a variable must not silently weaken this.
    pub fn from_env() -> Self {
        match std::env::var("FLEET_OVERLAY_ATTRIBUTION")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "off" => Attribution::Off,
            "best-effort" | "besteffort" | "open" => Attribution::BestEffort,
            _ => Attribution::Enforce,
        }
    }
}

/// What should happen to one egress packet. Split out so the rule is testable without a utun.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Egress {
    /// Already carries a sandbox address; send as-is.
    AsIs,
    /// Anonymous but identified: stamp this address on before sending.
    Stamp(Ipv4Addr),
    /// Anonymous and unidentifiable.
    Drop,
}

/// Decide what to do with a packet leaving through the tunnel.
///
/// Only traffic sourced from the **gateway address** is touched. That is precisely the
/// anonymous case: the kernel picks the interface address when a workload never chose one,
/// which is what an uninjected binary does. A packet already carrying some other address in
/// the node's own `/24` is left alone — it has an identity, and pf's anti-spoof rules have
/// already established that the sender may use it, so second-guessing that here would only
/// add a way to get it wrong.
///
/// Pure: `owner` is the uid the caller resolved for the flow, or `None` if nobody owns it.
pub fn egress_action(
    src: Ipv4Addr,
    gateway: Option<Ipv4Addr>,
    owner: Option<u32>,
    mode: Attribution,
) -> Egress {
    if mode == Attribution::Off || Some(src) != gateway {
        return Egress::AsIs;
    }
    match owner {
        // A sandbox: give it the address it should have been using.
        Some(uid) => match gateway.and_then(|gw| crate::sandbox_ip::ip_for_uid(uid, gw)) {
            Some(ip) => Egress::Stamp(ip),
            // Owned, but not by a sandbox — the agent's own traffic, which legitimately
            // speaks as the node. Ingress proxying is the case that matters: a gateway
            // connection to a backend on another node originates here, as root, and
            // travels the same tunnel. Dropping it would take out every Ingress whose
            // backend is remote. Nothing is impersonated by letting it past: it keeps the
            // gateway address, which is no sandbox's identity.
            None => Egress::AsIs,
        },
        // Nobody owns the port, so there is no basis for saying who sent this.
        None if mode == Attribution::Enforce => Egress::Drop,
        None => Egress::AsIs,
    }
}

/// What ties the fragments of one datagram together: its identification field, its endpoints
/// and its protocol. Deliberately keyed on the address the fragments actually carry — the
/// pre-stamp one — because that is what a later piece will arrive with.
type FragKey = (u16, u32, u32, u8);

/// How long a fragmented datagram's stamp is remembered.
///
/// Bounded by how long a receiver will hold pieces waiting for the rest; keeping it beyond
/// that serves nothing, and keeping it too briefly loses the tail of a slow datagram.
const FRAG_TTL: Duration = Duration::from_secs(30);

/// Cap on datagrams tracked at once, so a workload that emits first-fragments and never
/// finishes them cannot grow this without limit.
const FRAG_MAX: usize = 4096;

const RETURN_MAX: usize = 65536;

struct ReturnFlow {
    gateway: Ipv4Addr,
    expires: Instant,
    closing: bool,
}

impl ReturnFlow {
    fn refresh(&mut self, pkt: &[u8], now: Instant) {
        let header = usize::from(pkt[0] & 15) * 4;
        if pkt[9] == crate::flowattr::IPPROTO_TCP {
            let flags = pkt.get(header + 13).copied().unwrap_or(0);
            if flags & 0x12 == 0x02 {
                // A new connection may reuse the same tuple after its predecessor closes.
                self.closing = false;
            }
            self.closing |= flags & 0x05 != 0;
        }
        self.expires = now
            + Duration::from_secs(if self.closing || pkt[9] == crate::flowattr::IPPROTO_UDP {
                60
            } else {
                86400
            });
    }
}

/// Reverse translation is essential for TCP: the kernel's local tuple still names the
/// gateway after the tunnel stamps a sandbox source. Replies must recover that tuple.
/// Flow and fragment tables are bounded; expiry follows TCP idle, UDP and closing flows.
#[derive(Default)]
struct Returns {
    flows: HashMap<crate::pfstate::Flow, ReturnFlow>,
    fragments: HashMap<FragKey, (Ipv4Addr, Instant)>,
    swept: Option<Instant>,
}

impl Returns {
    fn sweep(&mut self, now: Instant) {
        if self
            .swept
            .is_none_or(|at| now.duration_since(at) >= Duration::from_secs(10))
        {
            self.flows.retain(|_, flow| flow.expires > now);
            self.fragments.retain(|_, (_, expires)| *expires > now);
            self.swept = Some(now);
        }
    }

    fn stamp(&mut self, pkt: &mut [u8], ip: Ipv4Addr, now: Instant) -> bool {
        let Some(flow) = crate::ipedit::flow(pkt) else {
            return false;
        };
        self.sweep(now);
        let reply = crate::pfstate::Flow {
            proto: flow.proto,
            src: flow.dst,
            sport: flow.dport,
            dst: ip,
            dport: flow.sport,
        };
        if !self.flows.contains_key(&reply) && self.flows.len() >= RETURN_MAX {
            return false;
        }
        if !crate::ipedit::set_source(pkt, ip) {
            return false;
        }
        let mapping = self.flows.entry(reply).or_insert(ReturnFlow {
            gateway: flow.src,
            expires: now,
            closing: false,
        });
        mapping.refresh(pkt, now);
        true
    }

    fn restore(&mut self, pkt: &mut [u8], now: Instant) -> bool {
        self.sweep(now);
        let Some(frag) = crate::ipedit::fragment(pkt) else {
            return false;
        };
        let key = (
            frag.id,
            u32::from(crate::ipedit::source(pkt).unwrap()),
            u32::from(crate::ipedit::dest(pkt).unwrap()),
            pkt[9],
        );
        if frag.is_continuation() {
            return match self
                .fragments
                .get(&key)
                .filter(|(_, expires)| *expires > now)
            {
                Some((ip, _)) => crate::ipedit::set_dest(pkt, *ip),
                None => true,
            };
        }
        let Some(flow) = crate::ipedit::flow(pkt) else {
            return true;
        };
        let Some(mapping) = self
            .flows
            .get_mut(&flow)
            .filter(|mapping| mapping.expires > now)
        else {
            return true;
        };
        mapping.refresh(pkt, now);
        let ip = mapping.gateway;
        if frag.more {
            if self.fragments.len() >= FRAG_MAX && !self.fragments.contains_key(&key) {
                return false;
            }
            self.fragments.insert(key, (ip, now + FRAG_TTL));
        }
        crate::ipedit::set_dest(pkt, ip)
    }
}

pub struct Overlay {
    returns: RwLock<Returns>,
    utun: Arc<Utun>,
    udp: Arc<UdpSocket>,
    peers: Arc<PeerSet>,
    /// The utun's own address. A packet sourced from it is one no workload put an address on.
    gateway: Option<Ipv4Addr>,
    /// Resolves a flow to the uid behind it, so an anonymous packet can be given its
    /// sender's address.
    attributor: Arc<crate::flowattr::Attributor>,
    attribution: Attribution,
    /// Packets dropped for having no identifiable sender. Worth counting on its own: it is
    /// the one failure here that is silent from the workload's side.
    unattributed: AtomicU64,
    /// The address stamped on each fragmented datagram in flight, so its later pieces get the
    /// same one. See [`Overlay::attribute`].
    fragments: RwLock<HashMap<FragKey, (Ipv4Addr, Instant)>>,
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
            gateway: gateway_ip
                .split('/')
                .next()
                .and_then(|s| s.parse::<Ipv4Addr>().ok()),
            returns: RwLock::new(Returns::default()),
            attributor: Arc::new(crate::flowattr::Attributor::new()),
            attribution: Attribution::from_env(),
            unattributed: AtomicU64::new(0),
            fragments: RwLock::new(HashMap::new()),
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

    /// How many packets were dropped for having no identifiable sender.
    pub fn unattributed_drops(&self) -> u64 {
        self.unattributed.load(Ordering::Relaxed)
    }

    /// Give an outbound packet the address of the sandbox that sent it, if it left without
    /// one. Returns whether the packet should still be forwarded.
    ///
    /// The common case costs nothing: a workload whose source is already pinned fails the
    /// gateway comparison on the second line and never reaches the lookup. Only anonymous
    /// traffic pays, and only once per flow — the answer is cached (and re-confirmed against
    /// the socket it came from, so a recycled port cannot inherit an identity).
    fn attribute(&self, pkt: &mut [u8]) -> bool {
        if self.attribution == Attribution::Off {
            return true;
        }
        let Some(src) = crate::ipedit::source(pkt) else {
            return true;
        };
        if Some(src) != self.gateway {
            return true;
        }

        // A datagram too large for the tunnel is fragmented, and only the FIRST piece carries
        // a transport header. The rest have no ports, so nothing identifies their sender —
        // and stamping them differently from the first would be worse than dropping them,
        // since a receiver cannot reassemble pieces that claim different senders.
        //
        // So the answer is remembered for the datagram, not just the flow: the first fragment
        // is attributed the ordinary way, and its siblings are given the same address.
        let frag = crate::ipedit::fragment(pkt);
        let key = frag.and_then(|f| {
            Some((
                f.id,
                u32::from(src),
                u32::from(crate::ipedit::dest(pkt)?),
                crate::ipedit::protocol(pkt)?,
            ))
        });
        if frag.is_some_and(|f| f.is_continuation()) {
            let stamp = key.and_then(|k| {
                let table = self.fragments.read().unwrap();
                table
                    .get(&k)
                    .filter(|(_, at)| Instant::now().duration_since(*at) < FRAG_TTL)
                    .map(|(ip, _)| *ip)
            });
            return match stamp {
                Some(ip) => {
                    crate::ipedit::set_source(pkt, ip);
                    true
                }
                // Its first fragment was never seen or has expired, so this piece cannot be
                // placed. Treated exactly like any other unattributable packet.
                None => self.no_identity(),
            };
        }

        // The whole flow, not just the port: it lets the attributor fall back to pf's state
        // table, which is the only thing that still remembers a socket that has closed.
        let owner = crate::ipedit::flow(pkt).and_then(|f| self.attributor.owner_uid_for(f));
        let action = egress_action(src, self.gateway, owner, self.attribution);
        // Remember the stamp for the pieces still to come.
        if let (Egress::Stamp(ip), Some(k), true) = (action, key, frag.is_some_and(|f| f.more)) {
            let mut table = self.fragments.write().unwrap();
            let now = Instant::now();
            table.retain(|_, (_, at)| now.duration_since(*at) < FRAG_TTL);
            if table.len() < FRAG_MAX {
                table.insert(k, (ip, now));
            }
        }
        match action {
            Egress::AsIs => true,
            Egress::Stamp(ip) => self.returns.write().unwrap().stamp(pkt, ip, Instant::now()),
            Egress::Drop => self.no_identity(),
        }
    }

    /// What happens to a packet whose sender could not be established. Returns whether to
    /// forward it anyway.
    fn no_identity(&self) -> bool {
        if self.attribution != Attribution::Enforce {
            return true;
        }
        let n = self.unattributed.fetch_add(1, Ordering::Relaxed);
        // Every packet of a flow that cannot be attributed hits this, so logging each one
        // would bury the node in a message it can do nothing about. Powers of two keep the
        // first occurrence visible and the rest proportionate.
        if n == 0 || n.is_power_of_two() {
            tracing::warn!(
                dropped = n + 1,
                "overlay: egress packet with no identifiable sender"
            );
        }
        false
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
                                if egress.attribute(&mut buf[..n]) {
                                    let _ = egress.udp.send_to(&buf[..n], ep);
                                }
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
                if accept_ingress(ingress.my_net, sender_net, &buf[..n])
                    && ingress
                        .returns
                        .write()
                        .unwrap()
                        .restore(&mut buf[..n], Instant::now())
                {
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

    fn transport(src: &str, dst: &str, sport: u16, dport: u16, proto: u8) -> Vec<u8> {
        let mut pkt = ipv4(src, dst);
        pkt.resize(40, 0);
        pkt[9] = proto;
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[33] = 0x10;
        pkt
    }

    #[test]
    fn replies_recover_the_original_socket_tuple_for_tcp_and_udp() {
        let now = Instant::now();
        for proto in [6, 17] {
            let mut table = Returns::default();
            let mut request = transport("100.64.5.1", "100.64.9.4", 42000, 8080, proto);
            assert!(table.stamp(&mut request, "100.64.5.7".parse().unwrap(), now));
            assert_eq!(
                crate::ipedit::source(&request),
                Some("100.64.5.7".parse().unwrap())
            );
            let mut reply = transport("100.64.9.4", "100.64.5.7", 8080, 42000, proto);
            assert!(table.restore(&mut reply, now));
            assert_eq!(
                crate::ipedit::dest(&reply),
                Some("100.64.5.1".parse().unwrap())
            );
            let mut unrelated = transport("100.64.9.8", "100.64.5.7", 8080, 42000, proto);
            assert!(table.restore(&mut unrelated, now));
            assert_eq!(
                crate::ipedit::dest(&unrelated),
                Some("100.64.5.7".parse().unwrap())
            );
        }
    }

    #[test]
    fn reply_fragments_share_translation_and_expired_udp_flows_are_retired() {
        let now = Instant::now();
        let mut table = Returns::default();
        let mut request = transport("100.64.5.1", "100.64.9.4", 42000, 8080, 17);
        table.stamp(&mut request, "100.64.5.7".parse().unwrap(), now);
        let mut reply = transport("100.64.9.4", "100.64.5.7", 8080, 42000, 17);
        reply[6] = 0x20;
        assert!(table.restore(&mut reply, now));
        let mut tail = transport("100.64.9.4", "100.64.5.7", 0, 0, 17);
        tail[7] = 1;
        assert!(table.restore(&mut tail, now));
        assert_eq!(
            crate::ipedit::dest(&tail),
            Some("100.64.5.1".parse().unwrap())
        );
        table.sweep(now + Duration::from_secs(61));
        assert!(table.flows.is_empty() && table.fragments.is_empty());
    }

    #[test]
    fn tcp_close_survives_final_acks_in_both_directions() {
        let now = Instant::now();
        let ip = "100.64.5.7".parse().unwrap();
        for closed_by_peer in [false, true] {
            let mut table = Returns::default();
            let mut request = transport("100.64.5.1", "100.64.9.4", 42000, 8080, 6);
            assert!(table.stamp(&mut request, ip, now));
            let mut reply = transport("100.64.9.4", "100.64.5.7", 8080, 42000, 6);
            if closed_by_peer {
                reply[33] = 0x11;
                assert!(table.restore(&mut reply, now));
            } else {
                request = transport("100.64.5.1", "100.64.9.4", 42000, 8080, 6);
                request[33] = 0x11;
                assert!(table.stamp(&mut request, ip, now));
            }
            // Both directions may send ACKs after the FIN; neither reopens the mapping.
            request = transport("100.64.5.1", "100.64.9.4", 42000, 8080, 6);
            reply = transport("100.64.9.4", "100.64.5.7", 8080, 42000, 6);
            assert!(table.stamp(&mut request, ip, now));
            assert!(table.restore(&mut reply, now));
            table.sweep(now + Duration::from_secs(61));
            assert!(table.flows.is_empty());
        }
    }

    #[test]
    fn completed_tcp_connections_release_capacity() {
        let now = Instant::now();
        let ip = "100.64.5.7".parse().unwrap();
        let mut table = Returns::default();
        for n in 0..RETURN_MAX {
            let dst = if n < 32768 {
                "100.64.9.4"
            } else {
                "100.64.10.4"
            };
            let port = 1024 + (n % 32768) as u16;
            let mut fin = transport("100.64.5.1", dst, port, 8080, 6);
            fin[33] = 0x11;
            assert!(table.stamp(&mut fin, ip, now));
            let mut ack = transport("100.64.5.1", dst, port, 8080, 6);
            assert!(table.stamp(&mut ack, ip, now));
        }
        let request = transport("100.64.5.1", "100.64.11.4", 42000, 8080, 6);
        assert!(!table.stamp(&mut request.clone(), ip, now));
        assert!(table.stamp(&mut request.clone(), ip, now + Duration::from_secs(61)));
        assert_eq!(table.flows.len(), 1);
    }

    #[test]
    fn a_new_tcp_syn_reopens_a_reused_tuple() {
        let now = Instant::now();
        let ip = "100.64.5.7".parse().unwrap();
        let mut table = Returns::default();
        let mut fin = transport("100.64.5.1", "100.64.9.4", 42000, 8080, 6);
        fin[33] = 0x11;
        assert!(table.stamp(&mut fin, ip, now));
        let mut syn = transport("100.64.5.1", "100.64.9.4", 42000, 8080, 6);
        syn[33] = 0x02;
        assert!(table.stamp(&mut syn, ip, now + Duration::from_secs(1)));
        table.sweep(now + Duration::from_secs(61));
        assert_eq!(table.flows.len(), 1);
    }

    const GW: Option<Ipv4Addr> = Some(Ipv4Addr::new(100, 64, 5, 1));

    /// Traffic that already carries a sandbox address is never rewritten. pf's anti-spoof
    /// rules have already bound that address to the uid that sent it, so re-deciding it here
    /// could only introduce a disagreement between the two.
    #[test]
    fn an_identified_packet_is_left_alone() {
        let sbx: Ipv4Addr = "100.64.5.7".parse().unwrap();
        for mode in [
            Attribution::Enforce,
            Attribution::BestEffort,
            Attribution::Off,
        ] {
            assert_eq!(egress_action(sbx, GW, None, mode), Egress::AsIs);
            assert_eq!(egress_action(sbx, GW, Some(21009), mode), Egress::AsIs);
        }
    }

    /// The anonymous case: sourced from the gateway because no address was ever chosen.
    #[test]
    fn an_anonymous_packet_gets_its_owners_address() {
        let gw = GW.unwrap();
        assert_eq!(
            egress_action(gw, GW, Some(21007), Attribution::Enforce),
            Egress::Stamp("100.64.5.7".parse().unwrap())
        );
    }

    #[test]
    fn an_unidentifiable_packet_is_dropped_by_default() {
        let gw = GW.unwrap();
        assert_eq!(
            egress_action(gw, GW, None, Attribution::Enforce),
            Egress::Drop
        );
        assert_eq!(
            egress_action(gw, GW, None, Attribution::BestEffort),
            Egress::AsIs,
            "best-effort forwards rather than drops"
        );
        assert_eq!(egress_action(gw, GW, None, Attribution::Off), Egress::AsIs);
    }

    /// A uid outside the sandbox range must not become an address — otherwise any process on
    /// the node that got a packet onto the tunnel would be handed a sandbox identity computed
    /// from its uid — but it must still be allowed through.
    ///
    /// The agent's own traffic is exactly this case, and it is not hypothetical: an Ingress
    /// whose backend sits on another node is proxied from the agent, as root, over this
    /// tunnel. Dropping it would break every such Ingress. Passing it impersonates nothing,
    /// because it keeps the gateway address, which belongs to no sandbox.
    #[test]
    fn a_non_sandbox_uid_keeps_the_node_address_and_is_not_dropped() {
        let gw = GW.unwrap();
        for uid in [0, 501, 20999, 21255, 30000] {
            assert_eq!(
                egress_action(gw, GW, Some(uid), Attribution::Enforce),
                Egress::AsIs,
                "uid {uid} must neither gain a sandbox address nor be dropped"
            );
        }
    }

    /// Unrecognised settings must not quietly disable this.
    #[test]
    fn the_default_mode_is_the_strict_one() {
        assert_eq!(Attribution::default(), Attribution::Enforce);
    }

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
