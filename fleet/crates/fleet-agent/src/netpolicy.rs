// SPDX-License-Identifier: MIT

//! NetworkPolicy enforcement (networking Layer 3). Because every sandbox has a real
//! overlay IP, "who may reach whom" is real pf policy between IPs (not the old uid hack).
//! Both directions and both protocols:
//!
//!   * **inbound** (`allow_from`) — the target is default-deny for new TCP connections and
//!     new UDP flows; only the listed Apps' sandbox IPs may open one.
//!   * **egress** (`allow_to`) — the target may only open connections to the listed Apps,
//!     and only *within the cluster*: the deny is scoped to the overlay range, so a policy
//!     about which Apps may talk never silently severs image pulls or an external database.
//!
//! Apps with no policy stay open. Established traffic is never matched — pf checks its
//! state table before the ruleset, and every `pass` here creates state.
//!
//! Every rule matches on an **address**, so all of it rests on a sandbox being unable to
//! use an address that isn't its own — to send from, or to receive on. That is
//! [`identity_rules`]: two pf rules per sandbox, keyed on the **uid it runs as**, which is
//! the one thing about a sandbox a workload cannot change. Without them the rules below
//! are decoration, because a process that sources from a neighbour's address inherits its
//! permissions, and one that binds a neighbour's address collects its traffic.
//!
//! Two other things narrow the same gap without enforcing it: the bind interposer asks a
//! sandbox to use its own IP, and the overlay drops a datagram whose source doesn't belong
//! to the peer it arrived from (`crate::overlay`). Both are worth having — the first is
//! what lets unmodified apps behave, the second covers the cross-node case — but only the
//! uid rules survive a workload that is trying to get around them.
//!
//! An `Ingress` publishes a port of an App to the outside world, and the policy treats that
//! as the grant it is: those ports stay open, everything else stays behind the deny.
//! Otherwise an App would be unreachable through its own Ingress — a gateway proxies from
//! the agent's process, so its connections carry the node's address and match no allow-list.
//!
//! `compile` (policies + app→IPs + exposed ports → pf rules) is pure and unit-tested;
//! `apply`/`teardown` load pf and need root. App→IP mappings come from each App's
//! `status.addresses` (every replica's overlay IP, injected from the heartbeats).

use std::collections::BTreeMap;
use std::io::Write;
use std::net::IpAddr;
use std::process::Command;

/// An address is only allowed into the ruleset if it is a bare IP. These values reach a
/// root-loaded pf config via `format!`; anything else (a hostname, an empty string, or —
/// the real hazard — a value carrying a newline, which would inject arbitrary pf rules) is
/// dropped rather than interpolated. App→IP mappings come from reported sandbox addresses,
/// so a malformed or hostile one can't turn into a firewall rule.
fn is_ip(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
}

/// A local sandbox's enforced network identity: the uid it runs as, and the one address it
/// is entitled to put on a packet.
///
/// The uid is what makes it enforceable. Everything else about a sandbox — its dylib, its
/// environment, which libc entry point it called — is under the workload's control, but the
/// uid it runs as is not, and pf can match on it. That turns "please use your own address"
/// into a rule the kernel applies.
pub struct Identity {
    pub uid: u32,
    pub ip: String,
}

/// Bind each address to the uid that owns it: a sandbox may only **send from** its own.
///
/// ```text
/// block drop out quick inet from ! <ip> to <overlay> user <uid>
/// ```
///
/// Every `NetworkPolicy` rule matches on a source address, so without this a workload that
/// simply sourced from a neighbour's IP would inherit that neighbour's permissions and the
/// policy layer would be decoration. Keyed on the uid because that is the one thing about a
/// sandbox a workload cannot change: not by swapping the injected dylib, clearing its
/// environment, re-execing, or going straight to the kernel with a raw syscall.
///
/// Scoped to the overlay — traffic leaving the cluster is sourced from the node's own
/// address by the route, and demanding a sandbox address there would break egress outright.
///
/// Emitted before address-based grants, and `quick`, so a forged packet is dropped before
/// those grants could admit it — including the pass rules a policy grants to the address being forged,
/// which is precisely the traffic an attacker would be imitating.
///
/// # The receiving direction is deliberately NOT here
///
/// The mirror rule — `block drop in ... to <ip> user != <uid>`, to stop a sandbox that
/// bound a neighbour's address from collecting its traffic — **cannot be used**. Measured
/// on a real node: it drops the legitimate owner's traffic too. An inbound TCP SYN arrives
/// before any connection exists, so pf has no socket whose owner it can resolve; the `!=`
/// then matches, and the SYN is dropped. It tests fine on UDP, where the socket already
/// exists, which is exactly what makes it a trap worth naming here.
///
/// What a sandbox may *listen on* is enforced elsewhere, by taking the bind away from it
/// rather than by pf: dsbx pre-binds the declared ports and the Seatbelt profile denies the
/// process every IP bind (`Isolation::listen_ports`). See docs/networking.md.
///
/// # The second rule: keep sandboxes off the overlay's own socket
///
/// The overlay is plain UDP on a socket bound to `0.0.0.0`, and it authenticates a datagram
/// only by *where it came from* — the source must sit in the sending node's `/24`
/// (`overlay::accept_ingress`). That is the right check for a hostile node, and no defence at
/// all against a local one: a sandbox can send UDP to its own node's overlay port and inject
/// a packet claiming to be from a **co-located** sandbox, which satisfies the check exactly.
/// The forged address then walks through whatever `pass` rule the policy grants it, because
/// a forwarded packet has no local socket for pf to attribute.
///
/// The anti-spoof rule above does not stop this: it is scoped to overlay destinations, and
/// the overlay port lives on a node's *physical* address. So block it directly. No workload
/// has business talking to the overlay socket — the agent is the only legitimate speaker, and
/// it runs as root, which no sandbox uid matches.
pub fn identity_rules(identities: &[Identity], overlay_cidr: &str, overlay_port: u16) -> String {
    let mut s = String::new();
    for id in identities {
        if !is_ip(&id.ip) {
            continue;
        }
        // Labelled so the drops can be attributed back to a sandbox. This rule is the one
        // that fails *silently*: `block drop` sends nothing back, so a workload it catches
        // hangs until it times out with nothing in any log to explain it. The label is what
        // lets the agent notice and say so — see [`antispoof_drops`].
        s.push_str(&format!(
            "block drop out quick inet from ! {} to {overlay_cidr} user {} label \"{}\"\n",
            id.ip,
            id.uid,
            antispoof_label(id.uid)
        ));
        // Every uid, not a range: `user <uid>` is the form measured to be honoured on the
        // send side, and a `>=` comparison — while it parses — is the same shape as the
        // `user !=` rule that turned out to be broken inbound. One rule per sandbox costs
        // nothing next to the one already emitted above.
        if overlay_port != 0 {
            s.push_str(&format!(
                "block drop out quick proto udp to any port {overlay_port} user {}\n",
                id.uid
            ));
        }
        // A record, not a grant.
        //
        // pf stamps every state entry with the rule that created it, so one rule per sandbox
        // makes a rule index an identity — and a state outlives the socket, which is the only
        // way to attribute a datagram from a workload that sent it and exited (see
        // `crate::pfstate`).
        //
        // It grants nothing. There is no default-deny outbound for it to override, it is not
        // `quick`, and it sits after the blocks above — so a forged source is still dropped
        // before this is reached, and any `quick` rule below still wins, because pf takes the
        // last match unless one is marked quick.
        s.push_str(&format!(
            "pass out inet from any to {overlay_cidr} user {} keep state label \"{}\"\n",
            id.uid,
            crate::pfstate::identity_label(id.uid)
        ));
    }
    s
}

/// Admit route-selected gateway sources to the tunnel only after checking their UID's
/// egress policy. Local destinations and the overlay transport socket remain forbidden;
/// the forwarder attributes and translates both directions before a peer sees this flow.
pub fn gateway_rules(
    policies: &[Policy],
    app_ips: &BTreeMap<String, Vec<String>>,
    identities: &[Identity],
    overlay_cidr: &str,
    overlay_port: u16,
) -> String {
    if overlay_port == 0 {
        return String::new();
    }
    let mut s = String::new();
    for id in identities {
        let Ok(ip) = id.ip.parse::<std::net::Ipv4Addr>() else {
            continue;
        };
        let [a, b, c, _] = ip.octets();
        let gateway = format!("{a}.{b}.{c}.1");
        s.push_str(&format!(
            "block drop out quick proto udp to any port {overlay_port} user {}\n",
            id.uid
        ));
        s.push_str(&format!(
            "block drop out quick inet from {gateway} to {a}.{b}.{c}.0/24 user {}\n",
            id.uid
        ));
        let app = app_ips
            .iter()
            .find(|(_, ips)| ips.contains(&id.ip))
            .map(|(app, _)| app);
        let mut allowed: Option<Vec<String>> = None;
        for p in policies.iter().filter(|p| Some(&p.target) == app) {
            if let Some(to) = &p.allow_to {
                let ips = allowed.get_or_insert_with(Vec::new);
                for target in to {
                    ips.extend(
                        app_ips
                            .get(target)
                            .into_iter()
                            .flatten()
                            .filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
                            .cloned(),
                    );
                }
            }
        }
        // An unknown App cannot be granted somebody else's policy or an unrestricted path.
        if app.is_none() {
            allowed = Some(Vec::new());
        }
        let destinations = allowed
            .clone()
            .unwrap_or_else(|| vec![overlay_cidr.to_string()]);
        for dst in destinations {
            for proto in ["tcp", "udp"] {
                s.push_str(&format!("pass out quick inet proto {proto} from {gateway} to {dst} user {} keep state label \"{}\"\n", id.uid, crate::pfstate::identity_label(id.uid)));
            }
        }
        // Includes unsupported protocols; do not admit an unidentifiable packet.
        s.push_str(&format!(
            "block drop out quick inet from {gateway} to {overlay_cidr} user {}\n",
            id.uid
        ));
    }
    s
}

/// The pf label carried by a sandbox's anti-spoof rule.
fn antispoof_label(uid: u32) -> String {
    format!("fleet-antispoof-{uid}")
}

/// How many packets each sandbox's anti-spoof rule has thrown away, by uid.
///
/// Reads pf's label counters. The columns are
/// `<label> <evaluations> <packets> <bytes> <in-pkts> <in-bytes> <out-pkts> <out-bytes>`, and
/// the one that matters is **packets** — the third. `evaluations` counts every packet the rule
/// was *considered* for, matched or not, so it climbs constantly on a busy node and says
/// nothing about drops. Measured on a real drop: evaluations went 13 -> 124 while packets went
/// 0 -> 3. Reading the wrong column here would turn a useful signal into noise, which is how
/// this output has been misread before.
pub fn antispoof_drops() -> BTreeMap<u32, u64> {
    let Ok(out) = Command::new("pfctl").arg("-sl").output() else {
        return BTreeMap::new();
    };
    let mut m = BTreeMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut f = line.split_whitespace();
        let (Some(label), Some(_evaluations), Some(packets)) = (f.next(), f.next(), f.next())
        else {
            continue;
        };
        let Some(uid) = label.strip_prefix("fleet-antispoof-") else {
            continue;
        };
        if let (Ok(uid), Ok(packets)) = (uid.parse::<u32>(), packets.parse::<u64>()) {
            m.insert(uid, packets);
        }
    }
    m
}

/// Rules that let a workload reach a **co-located** sandbox, with policy enforced by uid.
///
/// # The problem these solve
///
/// Intra-node traffic never touches the overlay, so nothing corrects its source — and for a
/// workload the bind interposer cannot reach, the kernel picks the *destination's* address
/// rather than the sandbox's own. The anti-spoof rule then drops it, correctly: a packet from
/// A carrying B's address, arriving at B, is an impersonation.
///
/// # Why identity does not need to be in the packet
///
/// A source address is only a *carrier* for identity. Here the identity is already available
/// where it matters: pf matches `user` on the way out, and a uid is the one thing a workload
/// cannot change. So the decision is made at the sender and the kernel's choice of source is
/// simply allowed to stand.
///
/// ```text
/// block drop out quick inet from any to <target> user <uid>   # denied pairs, FIRST
/// pass  out quick inet from <target> to <target>              # the source the kernel picks
/// pass  in  quick inet from <target> to <target>              # so the inbound deny lets it by
/// ```
///
/// Ordering is the design, and each line earns its place:
///
/// * the denies come first, so a pair policy forbids is dropped before anything permits it;
/// * `from <target> to <target>` is deliberately narrow — a sandbox that binds a *neighbour's*
///   address and aims elsewhere matches none of this and still meets the anti-spoof rule,
///   which is emitted after these and is unchanged (measured: its counter still rises);
/// * the inbound pass is what stops [`compile`]'s default-deny from eating traffic that has
///   already been vetted on the way out.
///
/// # The obligation this creates
///
/// That inbound pass admits co-located traffic **on the strength of it having been checked
/// outbound**. So the mirroring here has to be complete: a policy that is not mirrored is a
/// policy that is not enforced between neighbours. Both directions are therefore mirrored —
/// a target's `allow_from` and a sender's `allow_to` — and a pair is denied if *either* says
/// so, matching what [`compile`] does with addresses.
///
/// A sender whose App cannot be identified is treated as denied wherever a target restricts
/// its inbound. An address is only mapped to an App once that App reports it, so a replica
/// that has just started would otherwise get a window in which it is subject to no policy.
///
/// # What it costs
///
/// The receiving workload sees **its own address** as the peer, not the sender's. Identity is
/// enforced, not conveyed — right for policy, wrong for a workload that authenticates by peer
/// address. There is no knob that recovers this; it is the price of not rewriting the packet.
pub fn intra_node_rules(
    policies: &[Policy],
    app_ips: &BTreeMap<String, Vec<String>>,
    identities: &[Identity],
) -> String {
    // Same merge as `compile`: two policies naming one target are additive, so a target's
    // allow-list is the union of everything said about it.
    /// A target's merged allow-lists: (who may reach it, who it may reach). `None` on a side
    /// means no policy restricts that direction. Same shape `compile` uses.
    type Lists<'a> = (Option<Vec<&'a str>>, Option<Vec<&'a str>>);

    let mut merged: BTreeMap<&str, Lists> = BTreeMap::new();
    for p in policies {
        let e = merged.entry(p.target.as_str()).or_insert((None, None));
        if let Some(from) = &p.allow_from {
            e.0.get_or_insert_with(Vec::new)
                .extend(from.iter().map(String::as_str));
        }
        if let Some(to) = &p.allow_to {
            e.1.get_or_insert_with(Vec::new)
                .extend(to.iter().map(String::as_str));
        }
    }

    // Which App each address belongs to, for the addresses that are local sandboxes.
    let mut app_of: BTreeMap<&str, &str> = BTreeMap::new();
    for (app, ips) in app_ips {
        for ip in ips {
            app_of.insert(ip.as_str(), app.as_str());
        }
    }
    let locals: Vec<(&Identity, Option<&str>)> = identities
        .iter()
        .filter(|i| is_ip(&i.ip))
        .map(|i| (i, app_of.get(i.ip.as_str()).copied()))
        .collect();
    if locals.is_empty() {
        return String::new();
    }

    let mut s = String::new();
    for (sender, sender_app) in &locals {
        for (target, target_app) in &locals {
            let lists = target_app.and_then(|a| merged.get(a));
            let denied_inbound = match (lists.and_then(|l| l.0.as_ref()), sender_app) {
                // The target restricts who may reach it, and this sender is not on the list —
                // or cannot be identified, which is treated the same way.
                (Some(from), Some(app)) => !from.contains(app),
                (Some(_), None) => true,
                (None, _) => false,
            };
            let denied_egress = match (
                sender_app
                    .and_then(|a| merged.get(a))
                    .and_then(|l| l.1.as_ref()),
                target_app,
            ) {
                (Some(to), Some(app)) => !to.contains(app),
                (Some(_), None) => true,
                (None, _) => false,
            };
            if denied_inbound || denied_egress {
                s.push_str(&format!(
                    "block drop out quick inet from any to {} user {}\n",
                    target.ip, sender.uid
                ));
            }
        }
    }
    // Everything not denied above may use the source the kernel picked for it.
    for (target, _) in &locals {
        s.push_str(&format!("pass out quick inet from {0} to {0}\n", target.ip));
        s.push_str(&format!("pass in quick inet from {0} to {0}\n", target.ip));
    }
    s
}

/// One policy to compile: the App it protects plus its two allow-lists, already reduced
/// from the object (see [`fleet_api::kinds::NetworkPolicySpec`]).
pub struct Policy {
    pub target: String,
    /// Who may reach the target. `None` = inbound unrestricted.
    pub allow_from: Option<Vec<String>>,
    /// Who the target may reach inside the cluster. `None` = egress unrestricted.
    pub allow_to: Option<Vec<String>>,
}

/// Compile policies into a pf ruleset. `app_ips` maps an App to its sandboxes' overlay IPs.
/// Pure. Non-IP addresses are skipped (see [`is_ip`]) so nothing but a validated IP is ever
/// interpolated into a pf rule.
///
/// Both directions cover TCP **and** UDP, and they are emitted as separate rules because
/// pf's `flags` keyword is TCP-only: TCP is matched on the SYN (`flags S/SA`) so only *new*
/// connections are denied, while UDP has no such handshake to key on and relies on pf's
/// state table — a datagram belonging to an existing state never reaches the ruleset at all.
///
/// `listen_map` gives, per replica address, where that replica's published ports actually
/// listen (see [`crate::listenport`]). It matters for exactly one rule below and the reason is
/// easy to miss: pf applies **translation before filtering on the way in**, so by the time a
/// filter rule is evaluated, a redirect has already rewritten the destination port. A grant
/// written against the published port would match nothing, the default-deny underneath would
/// take the packet, and an Ingress would stop working with no rule anywhere looking wrong.
pub fn compile(
    policies: &[Policy],
    app_ips: &BTreeMap<String, Vec<String>>,
    exposed: &BTreeMap<String, Vec<u16>>,
    listen_map: &BTreeMap<String, crate::listenport::Assignment>,
) -> String {
    /// A target's merged allow-lists: (who may reach it, who it may reach). `None` on a
    /// side means no policy restricts that direction.
    type Lists<'a> = (Option<Vec<&'a str>>, Option<Vec<&'a str>>);

    let ips_of = |app: &str| -> Vec<String> {
        app_ips
            .get(app)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|a| is_ip(a))
            .collect()
    };
    let ips_of_all =
        |apps: &[&str]| -> Vec<String> { apps.iter().flat_map(|a| ips_of(a)).collect() };
    // MERGE BY TARGET FIRST. Rules are emitted `quick`, so the first match wins — two
    // policies naming the same App would otherwise mean the first one's default-deny
    // shadowed the second one's passes, and the second policy would silently do nothing.
    // Allow-lists are additive, the way an operator writing two policies expects: each one
    // grants, and the deny covers whatever no policy granted.
    let mut merged: BTreeMap<&str, Lists> = BTreeMap::new();
    for p in policies {
        let e = merged.entry(p.target.as_str()).or_insert((None, None));
        if let Some(from) = &p.allow_from {
            e.0.get_or_insert_with(Vec::new)
                .extend(from.iter().map(String::as_str));
        }
        if let Some(to) = &p.allow_to {
            e.1.get_or_insert_with(Vec::new)
                .extend(to.iter().map(String::as_str));
        }
    }

    let mut s = String::new();
    for (target, (allow_from, allow_to)) in &merged {
        let targets = ips_of(target);

        if let Some(from) = allow_from {
            let allowed = ips_of_all(from);
            for t in &targets {
                for src in &allowed {
                    s.push_str(&format!(
                        "pass in quick inet proto tcp from {src} to {t} flags S/SA\n"
                    ));
                    s.push_str(&format!("pass in quick inet proto udp from {src} to {t}\n"));
                }
                // An `Ingress` publishes a port of this App to the outside world. That is
                // itself a grant, so the policy honours it rather than silently making the
                // App unreachable through its own Ingress — which is what happened while
                // the deny below was the only rule: a gateway proxies from the *agent's*
                // process, so its connections carry the node's address and match no
                // allow-list.
                //
                // The grant is the PORT, not the gateway. Trying to name the gateway means
                // pinning down which source address it uses — different for a local
                // sandbox and a peer's, and different again without the overlay — whereas
                // the port is exactly what the Ingress declared. It also costs nothing in
                // reach: that port is already open to anyone who can reach any node's
                // ingress listener, so admitting an in-cluster peer to it grants strictly
                // less than an outside client already has. Every other port of the App
                // stays behind the deny.
                for port in exposed.get(*target).into_iter().flatten() {
                    // The port the packet carries once it reaches the filter, which is the
                    // private one for a replica that binds its own sockets — see this
                    // function's docs for why using the published port here would silently
                    // close the Ingress.
                    let port = listen_map
                        .get(t.as_str())
                        .map_or(*port, |a| a.listen_port(*port));
                    s.push_str(&format!(
                        "pass in quick inet proto tcp from any to {t} port {port} flags S/SA\n"
                    ));
                    s.push_str(&format!(
                        "pass in quick inet proto udp from any to {t} port {port}\n"
                    ));
                }
                // Default-deny NEW inbound to the target (quick = first match wins, so the
                // passes above take precedence). Established traffic isn't matched.
                s.push_str(&format!(
                    "block drop in quick inet proto tcp from any to {t} flags S/SA\n"
                ));
                s.push_str(&format!(
                    "block drop in quick inet proto udp from any to {t}\n"
                ));
            }
        }

        if let Some(to) = allow_to {
            let allowed = ips_of_all(to);
            for t in &targets {
                // The target's own REPLIES are outbound packets, and the block below would
                // catch them unless they match existing state. Inbound that passes by
                // default policy creates none, so an egress-only policy opens the target
                // inbound *with state* — same "unrestricted" meaning as having no rule,
                // but now stateful. Skipped when another policy locks this target's
                // inbound: those pass rules already create the state.
                if allow_from.is_none() {
                    s.push_str(&format!("pass in quick inet from any to {t}\n"));
                }
                for dst in &allowed {
                    s.push_str(&format!("pass out quick inet from {t} to {dst}\n"));
                }
                // Deny the rest of the CLUSTER only. Egress to anything outside the overlay
                // range is deliberately untouched — a policy about which Apps may talk must
                // not silently cut off image pulls or an external database.
                let cidr = fleet_server::subnet::OVERLAY_CIDR;
                s.push_str(&format!(
                    "block drop out quick inet proto tcp from {t} to {cidr} flags S/SA\n"
                ));
                s.push_str(&format!(
                    "block drop out quick inet proto udp from {t} to {cidr}\n"
                ));
            }
        }
    }
    s
}

/// Loads pf policy on the node, tracking state so it can be torn down. Root; a no-op
/// unprivileged (so dev still runs, just without enforcement).
#[derive(Default)]
pub struct NetPolicy {
    pub(crate) listen_ports: crate::listenport::Allocator,
    hooked: bool,
    was_enabled: bool,
    last: String,
    last_translation: String,
    /// Anti-spoof drop counts at the previous report, so only a rise is mentioned.
    last_drops: BTreeMap<u32, u64>,
}

/// Splice a ruleset together in the order pf demands.
///
/// pf requires translation rules (`rdr`, `nat`) to appear **before** any filter rule, and
/// rejects the entire ruleset otherwise — so appending everything to the end of the system
/// config, which is where the filter rules already are, silently disables all enforcement
/// rather than adding to it.
///
/// Translation therefore goes in ahead of the first filter rule, and filter rules go on the
/// end. The section boundary is the first line beginning `anchor`, `pass`, `block` or
/// `load anchor`; `nat-anchor`, `rdr-anchor` and `scrub-anchor` are deliberately not in that
/// list, since they belong to the earlier sections and inserting before them would put our
/// rules ahead of the system's own translation.
fn compose(base: &str, translation: &str, filter: &str) -> String {
    let starts_filter = |line: &str| {
        let l = line.trim_start();
        l.starts_with("anchor")
            || l.starts_with("pass")
            || l.starts_with("block")
            || l.starts_with("load anchor")
    };
    let mut out = String::new();
    let mut placed = translation.trim().is_empty();
    for line in base.lines() {
        if !placed && starts_filter(line) {
            out.push_str("# fleet port redirects\n");
            out.push_str(translation);
            placed = true;
        }
        out.push_str(line);
        out.push('\n');
    }
    if !placed {
        out.push_str("# fleet port redirects\n");
        out.push_str(translation);
    }
    out.push_str("\n# fleet network policy\n");
    out.push_str(filter);
    out
}

impl NetPolicy {
    pub(crate) fn has_rules(&self) -> bool {
        !self.last.is_empty() || !self.last_translation.is_empty()
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// Recompile + reload pf policy, but only when the ruleset changed.
    // Each input is a distinct, independently-sourced part of the ruleset; bundling them into
    // a struct would only move the same list one line up.
    #[allow(clippy::too_many_arguments)]
    pub fn apply(
        &mut self,
        policies: &[Policy],
        app_ips: &BTreeMap<String, Vec<String>>,
        exposed: &BTreeMap<String, Vec<u16>>,
        identities: &[Identity],
        overlay_cidr: &str,
        overlay_port: u16,
        listen: &BTreeMap<String, (String, crate::listenport::Assignment)>,
    ) -> std::io::Result<()> {
        if !keg::network::is_root() {
            return Ok(());
        }
        // The redirects and the ports the policy matches on are derived from the SAME
        // assignment here, rather than passed in separately. They have to agree — a redirect
        // rewrites the destination port before the filter sees it — and deriving both from
        // one input is what makes disagreeing impossible rather than merely unlikely.
        let translation = crate::listenport::redirect_rules(listen);
        let by_ip: BTreeMap<String, crate::listenport::Assignment> = listen
            .values()
            .map(|(ip, a)| (ip.clone(), a.clone()))
            .collect();
        // Identity first: it is what every rule below depends on being true, and it
        // applies whether or not any NetworkPolicy exists.
        let rules = format!(
            "{}{}{}{}{}",
            // Before ANY state-creating pass, including the local-source exceptions.
            crate::listenport::confine_rules(listen),
            // FIRST, ahead of the anti-spoof rules: co-located traffic carries the
            // destination's address rather than the sender's, and these are what decide it —
            // by uid, at the sender. Anything they do not match falls through to anti-spoof
            // exactly as before, which is what keeps a forged neighbour address blocked.
            gateway_rules(policies, app_ips, identities, overlay_cidr, overlay_port),
            intra_node_rules(policies, app_ips, identities),
            identity_rules(identities, overlay_cidr, overlay_port),
            compile(policies, app_ips, exposed, &by_ip)
        );
        if rules == self.last && translation == self.last_translation {
            return Ok(());
        }
        if !self.hooked {
            self.was_enabled = pf_enabled();
            if !self.was_enabled && !run(&["pfctl", "-e"])?.success() {
                return Err(std::io::Error::other("could not enable pf"));
            }
        }
        self.hooked = true;
        let base = std::fs::read_to_string("/etc/pf.conf").unwrap_or_default();
        let combined = compose(&base, &translation, &rules);
        // Feed the ruleset to `pfctl -f -` on stdin rather than staging it in a shared temp
        // file: a fixed, predictable path under a world-writable dir (`/tmp/...`) that root
        // then loads is a symlink/TOCTOU foothold — a local user could pre-plant the path or
        // swap its contents between the write and pfctl reading it, loading arbitrary rules
        // as root. Nothing touches the filesystem this way.
        let mut epoch = crate::pfstate::RULE_EPOCH.write().unwrap();
        *epoch = None;
        if !load_ruleset(&combined)?.success() {
            return Err(std::io::Error::other("pf rejected the network ruleset"));
        }
        *epoch = Some(std::time::Instant::now());
        self.last = rules;
        self.last_translation = translation;
        Ok(())
    }

    /// Say something when a sandbox's traffic is being silently thrown away.
    ///
    /// `block drop` returns nothing to the sender, so a workload whose packets this rule
    /// catches simply hangs — no error, no log, nothing to search for. The usual cause is a
    /// workload the bind interposer could not be injected into: its source address is never
    /// corrected, and for a destination on its **own node** nothing else corrects it either,
    /// because intra-node traffic does not pass through the overlay. See docs/networking.md.
    ///
    /// Only reports a *rise*, and only once per report, so a node that dropped something an
    /// hour ago stays quiet.
    pub fn report_drops(&mut self, ip_of_uid: &BTreeMap<u32, String>) {
        if !keg::network::is_root() {
            return;
        }
        for (uid, count) in antispoof_drops() {
            let before = self.last_drops.get(&uid).copied().unwrap_or(0);
            // A reload resets the counters; treat a decrease as a fresh start rather than
            // reporting a negative rise.
            if count > before {
                tracing::warn!(
                    uid,
                    ip = ip_of_uid.get(&uid).map(String::as_str).unwrap_or("?"),
                    dropped = count - before,
                    "a sandbox is sending from an address that is not its own, and pf is \
                     discarding it silently. Most often a workload the bind interposer could \
                     not be injected into (see docs/networking.md, L1)"
                );
            }
            self.last_drops.insert(uid, count);
        }
    }

    /// Restore pf on shutdown (root).
    pub fn teardown(&mut self) {
        if self.hooked && keg::network::is_root() {
            let _ = run(&["pfctl", "-f", "/etc/pf.conf"]);
            if !self.was_enabled {
                let _ = run(&["pfctl", "-d"]);
            }
        }
    }
}

fn pf_enabled() -> bool {
    Command::new("pfctl")
        .args(["-s", "info"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("Status: Enabled"))
        .unwrap_or(false)
}

fn run(args: &[&str]) -> std::io::Result<std::process::ExitStatus> {
    Command::new(args[0])
        .args(&args[1..])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
}

/// Load a pf ruleset by piping it to `pfctl -f -` on stdin — no temp file on disk, so there
/// is no shared-path symlink/TOCTOU window for the root-loaded config.
pub(crate) fn load_ruleset(ruleset: &str) -> std::io::Result<std::process::ExitStatus> {
    use std::process::Stdio;
    let mut child = Command::new("pfctl")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(ruleset.as_bytes())?;
        // Drop stdin to send EOF so pfctl stops reading and proceeds.
    }
    child.wait()
}

#[cfg(test)]
mod tests {
    /// Each sandbox's anti-spoof rule carries its own label, which is what lets a drop be
    /// attributed back to the workload it silently cost.
    #[test]
    fn production_rule_components_parse_without_loading_pf() {
        use std::process::Stdio;
        let identities = vec![Identity {
            uid: 21007,
            ip: "100.64.5.7".into(),
        }];
        let ips = BTreeMap::from([
            ("sender".into(), vec!["100.64.5.7".into()]),
            ("target".into(), vec!["100.64.9.4".into()]),
        ]);
        let policies = vec![Policy {
            target: "sender".into(),
            allow_from: Some(vec!["target".into()]),
            allow_to: Some(vec!["target".into()]),
        }];
        let assignment = crate::listenport::Assignment {
            moved: BTreeMap::from([(8080, 20000)]),
        };
        let listen =
            BTreeMap::from([("sender-0".into(), ("100.64.5.7".into(), assignment.clone()))]);
        let filter = format!(
            "{}{}{}{}{}",
            crate::listenport::confine_rules(&listen),
            gateway_rules(&policies, &ips, &identities, "100.64.0.0/10", 51820),
            intra_node_rules(&policies, &ips, &identities),
            identity_rules(&identities, "100.64.0.0/10", 51820),
            compile(
                &policies,
                &ips,
                &BTreeMap::new(),
                &BTreeMap::from([("100.64.5.7".into(), assignment)])
            )
        );
        let rules = compose(
            &std::fs::read_to_string("/etc/pf.conf").unwrap(),
            &crate::listenport::redirect_rules(&listen),
            &filter,
        );
        let mut child = Command::new("/sbin/pfctl")
            .args(["-n", "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(rules.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn gateway_admission_checks_egress_and_never_admits_local_spoofing() {
        let ids = vec![Identity {
            uid: 21007,
            ip: "100.64.5.7".into(),
        }];
        let ips = BTreeMap::from([
            ("sender".into(), vec!["100.64.5.7".into()]),
            ("target".into(), vec!["100.64.9.4".into()]),
        ]);
        let policies = vec![Policy {
            target: "sender".into(),
            allow_from: None,
            allow_to: Some(vec!["target".into()]),
        }];
        let rules = gateway_rules(&policies, &ips, &ids, "100.64.0.0/10", 51820);
        assert!(rules.contains("from 100.64.5.1 to 100.64.9.4 user 21007 keep state"));
        let pass = rules.find("pass out").unwrap();
        assert!(rules.find("to any port 51820 user 21007").unwrap() < pass);
        assert!(rules.find("from 100.64.5.1 to 100.64.5.0/24").unwrap() < pass);
        assert!(!rules.contains("pass out quick inet proto tcp from 100.64.5.1 to 100.64.0.0/10"));
        assert!(rules
            .ends_with("block drop out quick inet from 100.64.5.1 to 100.64.0.0/10 user 21007\n"));
        assert!(gateway_rules(&[], &ips, &ids, "100.64.0.0/10", 0).is_empty());
    }

    #[test]
    fn anti_spoof_rules_are_labelled_per_sandbox() {
        let rules = identity_rules(&ids(), "100.64.0.0/10", 51820);
        assert!(rules.contains("label \"fleet-antispoof-21002\""), "{rules}");
        assert!(rules.contains("label \"fleet-antispoof-21003\""), "{rules}");
        // Distinct per sandbox, or the counter could not say which one is affected.
        assert_ne!(antispoof_label(21002), antispoof_label(21003));
    }

    // --- intra-node (uid-keyed) enforcement -------------------------------------------
    //
    // These matter more than their size suggests. The inbound `pass ... from <t> to <t>`
    // admits co-located traffic on the strength of it having been vetted OUTBOUND, so a
    // policy these fail to mirror is a policy that is not enforced between neighbours.

    /// An app map matching `ids()` — which are 100.64.0.2 (uid 21002) and 100.64.0.3
    /// (uid 21003). The shared `app_ips()` fixture uses different addresses, and an address
    /// that no App claims is deliberately treated as unidentifiable, so reusing it here would
    /// have every sender denied for the wrong reason.
    fn local_ips() -> BTreeMap<String, Vec<String>> {
        [
            ("db".to_string(), vec!["100.64.0.2".to_string()]),
            ("api".to_string(), vec!["100.64.0.3".to_string()]),
        ]
        .into()
    }

    /// With no policy at all, neighbours may talk — and the only rules are the permissive
    /// ones. Nothing is denied, because nothing said to deny it.
    #[test]
    fn with_no_policy_neighbours_may_reach_each_other() {
        let r = intra_node_rules(&[], &local_ips(), &ids());
        assert!(!r.contains("block"), "nothing should be denied: {r}");
        assert!(r.contains("pass out quick inet from 100.64.0.2 to 100.64.0.2"));
        assert!(r.contains("pass in quick inet from 100.64.0.2 to 100.64.0.2"));
    }

    /// A target's inbound allow-list is mirrored by uid: a sender not on it is denied at the
    /// source, where its identity is, rather than at the target, where its address is wrong.
    #[test]
    fn an_inbound_policy_is_mirrored_onto_the_senders_uid() {
        // db admits only `web`, which is not local here — so api (uid 21003) is denied.
        let r = intra_node_rules(&[inbound("db", &["web"])], &local_ips(), &ids());
        assert!(
            r.contains("block drop out quick inet from any to 100.64.0.2 user 21003"),
            "api's uid must be denied at the source: {r}"
        );
        // …and the deny must precede the pass that would otherwise admit it.
        let deny = r.find("block drop out quick inet from any to 100.64.0.2 user 21003");
        let pass = r.find("pass out quick inet from 100.64.0.2 to 100.64.0.2");
        assert!(
            deny < pass,
            "the deny must come first, or it never applies:\n{r}"
        );
    }

    /// The allowed sender is NOT denied — the mirror grants by omission, the same way
    /// `compile` does.
    #[test]
    fn a_permitted_sender_is_left_alone() {
        let r = intra_node_rules(&[inbound("db", &["api"])], &local_ips(), &ids());
        assert!(
            !r.contains("to 100.64.0.2 user 21003"),
            "api is on db's allow-list and must not be denied: {r}"
        );
    }

    /// The sender's OWN egress policy is mirrored too. Without this, adding the permissive
    /// rules would let a locked-down App reach a neighbour it is forbidden to talk to — the
    /// address-matched egress rule cannot catch it, because the address is wrong.
    #[test]
    fn an_egress_policy_is_mirrored_too() {
        let r = intra_node_rules(&[egress("api", &["web"])], &local_ips(), &ids());
        assert!(
            r.contains("block drop out quick inet from any to 100.64.0.2 user 21003"),
            "api may only reach web, so its uid must be denied toward db: {r}"
        );
    }

    /// Either direction denying is enough — matching `compile`, where the target's inbound
    /// deny and the sender's egress deny both apply.
    #[test]
    fn either_direction_denying_is_enough() {
        let both = intra_node_rules(
            &[inbound("db", &["api"]), egress("api", &["web"])],
            &local_ips(),
            &ids(),
        );
        assert!(
            both.contains("block drop out quick inet from any to 100.64.0.2 user 21003"),
            "db admits api, but api may not reach db — the pair must still be denied: {both}"
        );
    }

    /// A sender whose App is unknown is denied wherever a target restricts inbound. An
    /// address is only mapped to an App once that App reports it, so trusting the gap would
    /// give a just-started replica a window in which no policy applies to it.
    #[test]
    fn an_unidentifiable_sender_is_denied_rather_than_trusted() {
        // Only `db` is mapped; 100.64.1.3 belongs to no known App.
        let partial: BTreeMap<String, Vec<String>> =
            [("db".to_string(), vec!["100.64.0.2".to_string()])].into();
        let r = intra_node_rules(&[inbound("db", &["api"])], &partial, &ids());
        assert!(
            r.contains("block drop out quick inet from any to 100.64.0.2 user 21003"),
            "an unidentifiable sender must not be admitted by default: {r}"
        );
    }

    /// The permissive rules are deliberately narrow: `from <t> to <t>` and nothing wider. A
    /// sandbox binding a NEIGHBOUR's address and aiming elsewhere matches none of them and
    /// still meets the anti-spoof rule.
    #[test]
    fn the_permissive_rules_only_cover_the_self_addressed_case() {
        let r = intra_node_rules(&[], &local_ips(), &ids());
        for line in r.lines().filter(|l| l.starts_with("pass ")) {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (from, to) = (f[f.len() - 3], f[f.len() - 1]);
            assert_eq!(
                from, to,
                "a permissive rule must only admit traffic addressed to itself: {line}"
            );
        }
    }

    /// **An Ingress grant must name the port the packet will actually carry.**
    ///
    /// pf translates before it filters on the way in, so for a replica whose published port is
    /// redirected to a private one, the packet reaching the filter carries the *private*
    /// port. A grant written against the published port matches nothing, the default-deny
    /// below it takes the packet, and the Ingress stops working — with every rule in the
    /// ruleset looking perfectly reasonable.
    #[test]
    fn an_ingress_grant_follows_the_port_the_replica_listens_on() {
        let exposed: BTreeMap<String, Vec<u16>> = [("db".to_string(), vec![5432])].into();
        // 100.64.0.5 is `db`'s address in these fixtures; it listens on 20000 instead.
        let mut moved = crate::listenport::Assignment::default();
        moved.moved.insert(5432, 20000);
        let listen: BTreeMap<String, crate::listenport::Assignment> =
            [("100.64.0.5".to_string(), moved)].into();

        let rules = compile(&[inbound("db", &["api"])], &app_ips(), &exposed, &listen);
        assert!(
            rules.contains("pass in quick inet proto tcp from any to 100.64.0.5 port 20000"),
            "the grant must name the port the packet carries after translation: {rules}"
        );
        assert!(
            !rules.contains("to 100.64.0.5 port 5432"),
            "a grant on the published port would never match: {rules}"
        );

        // …and a replica that was not moved is untouched, which is every replica by default.
        let plain = compile(
            &[inbound("db", &["api"])],
            &app_ips(),
            &exposed,
            &no_moves(),
        );
        assert!(
            plain.contains("pass in quick inet proto tcp from any to 100.64.0.5 port 5432"),
            "an unmoved replica keeps its published port: {plain}"
        );
    }

    /// pf rejects a ruleset whose translation rules follow a filter rule — and a rejected
    /// ruleset means *nothing* is enforced, not that the redirects are missing. So the
    /// ordering is asserted directly, on a base that has the same shape as the system's.
    #[test]
    fn translation_is_spliced_before_the_filter_section() {
        let base = "scrub-anchor \"com.apple/*\"\n\
                    nat-anchor \"com.apple/*\"\n\
                    rdr-anchor \"com.apple/*\"\n\
                    anchor \"com.apple/*\"\n\
                    load anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"\n";
        let out = super::compose(
            base,
            "rdr inet proto tcp from any to 1.2.3.4 -> 1.2.3.4\n",
            "block drop out quick inet from any to any\n",
        );
        let rdr = out.find("rdr inet proto tcp").expect("redirect missing");
        // Matched at the start of a line: "anchor" is also a substring of "scrub-anchor",
        // "nat-anchor" and "rdr-anchor", and finding one of those instead would compare
        // against the wrong boundary entirely.
        let filter_anchor = out.find("\nanchor \"com.apple/*\"").unwrap();
        let block = out
            .find("block drop out quick")
            .expect("filter rule missing");
        assert!(
            rdr < filter_anchor,
            "redirect landed after the filter anchor"
        );
        assert!(rdr < block, "redirect landed after a filter rule");
        // ...but not ahead of the system's own translation anchors, which belong first.
        assert!(
            out.find("rdr-anchor").unwrap() < rdr,
            "our redirect jumped ahead of the system rdr-anchor"
        );
    }

    /// With nothing to redirect the base must come through untouched — no stray marker, and
    /// certainly no empty translation section that changes how pf parses the rest.
    #[test]
    fn no_redirects_leaves_the_base_alone() {
        let base = "anchor \"com.apple/*\"\n";
        let out = super::compose(base, "", "block drop in all\n");
        assert!(!out.contains("port redirects"));
        assert!(out.starts_with("anchor \"com.apple/*\"\n"));
        assert!(out.contains("block drop in all"));
    }

    /// A base with no filter section at all (an empty or minimal /etc/pf.conf) must still
    /// come out in a valid order rather than dropping the redirects on the floor.
    #[test]
    fn a_base_without_filter_rules_still_gets_its_redirects() {
        let out = super::compose(
            "",
            "rdr inet from any to 1.2.3.4 -> 1.2.3.4\n",
            "block drop in all\n",
        );
        let rdr = out.find("rdr inet").expect("redirect missing");
        let block = out.find("block drop in all").unwrap();
        assert!(rdr < block);
    }

    use super::*;

    fn app_ips() -> BTreeMap<String, Vec<String>> {
        [
            ("db".to_string(), vec!["100.64.0.5".to_string()]),
            ("api".to_string(), vec!["100.64.1.3".to_string()]),
            ("web".to_string(), vec!["100.64.2.1".to_string()]),
            ("cache".to_string(), vec!["100.64.3.7".to_string()]),
        ]
        .into()
    }
    /// No Ingress publishes anything — the shape most of these tests want.
    fn no_ingress() -> BTreeMap<String, Vec<u16>> {
        BTreeMap::new()
    }
    /// No replica listens anywhere but on the port it published — the ordinary case, and what
    /// every test below assumes unless it says otherwise.
    fn no_moves() -> BTreeMap<String, crate::listenport::Assignment> {
        BTreeMap::new()
    }
    fn inbound(target: &str, from: &[&str]) -> Policy {
        Policy {
            target: target.into(),
            allow_from: Some(from.iter().map(|s| s.to_string()).collect()),
            allow_to: None,
        }
    }
    fn egress(target: &str, to: &[&str]) -> Policy {
        Policy {
            target: target.into(),
            allow_from: None,
            allow_to: Some(to.iter().map(|s| s.to_string()).collect()),
        }
    }

    #[test]
    fn compiles_allow_list_and_default_deny() {
        // only `api` may reach `db`
        let rules = compile(
            &[inbound("db", &["api"])],
            &app_ips(),
            &no_ingress(),
            &no_moves(),
        );

        // api -> db allowed, on both protocols
        assert!(
            rules.contains("pass in quick inet proto tcp from 100.64.1.3 to 100.64.0.5 flags S/SA")
        );
        assert!(rules.contains("pass in quick inet proto udp from 100.64.1.3 to 100.64.0.5"));
        // db default-deny, on both protocols
        assert!(
            rules.contains("block drop in quick inet proto tcp from any to 100.64.0.5 flags S/SA")
        );
        assert!(rules.contains("block drop in quick inet proto udp from any to 100.64.0.5"));
        // web is NOT granted a pass to db -> it's denied by the block
        assert!(!rules.contains("from 100.64.2.1 to 100.64.0.5"));
        // db has no policy targeting web/api, so they aren't blocked
        assert!(!rules.contains("to 100.64.1.3"));
        assert!(!rules.contains("to 100.64.2.1"));
    }

    /// UDP is not an afterthought: a "default-deny" App that is still reachable over UDP
    /// is not default-deny at all, and that was true of every policy before this.
    #[test]
    fn a_denied_app_is_denied_on_udp_too() {
        let rules = compile(
            &[inbound("db", &[])],
            &app_ips(),
            &no_ingress(),
            &no_moves(),
        );
        assert!(rules.contains("block drop in quick inet proto udp from any to 100.64.0.5"));
        assert!(
            rules.contains("block drop in quick inet proto tcp from any to 100.64.0.5 flags S/SA")
        );
        assert!(
            !rules.contains("pass in quick inet proto"),
            "nothing allowed"
        );
    }

    /// Egress restricts who the target may CALL, inside the cluster only.
    #[test]
    fn egress_allows_the_named_apps_and_denies_the_rest_of_the_cluster() {
        let rules = compile(
            &[egress("web", &["api"])],
            &app_ips(),
            &no_ingress(),
            &no_moves(),
        );
        assert!(rules.contains("pass out quick inet from 100.64.2.1 to 100.64.1.3"));
        assert!(rules.contains(
            "block drop out quick inet proto tcp from 100.64.2.1 to 100.64.0.0/10 flags S/SA"
        ));
        assert!(
            rules.contains("block drop out quick inet proto udp from 100.64.2.1 to 100.64.0.0/10")
        );
        // `db` and `cache` were not named, so there is no pass for them — the block catches them.
        assert!(!rules.contains("to 100.64.0.5"));
        assert!(!rules.contains("to 100.64.3.7"));
    }

    /// The deny is scoped to the overlay. An egress policy must not cut a workload off from
    /// the registry it pulls from or a database outside the cluster — that is a `dsbx`
    /// question, not an orchestration one.
    #[test]
    fn egress_never_blocks_traffic_leaving_the_cluster() {
        let rules = compile(
            &[egress("web", &["api"])],
            &app_ips(),
            &no_ingress(),
            &no_moves(),
        );
        for line in rules.lines().filter(|l| l.starts_with("block drop out")) {
            assert!(
                line.ends_with("100.64.0.0/10") || line.ends_with("100.64.0.0/10 flags S/SA"),
                "an egress block must be scoped to the overlay range: {line}"
            );
        }
    }

    /// An egress-only policy leaves the target reachable — but statefully, so its own
    /// replies are not caught by its egress block. Getting this wrong makes an App that
    /// merely restricts who it calls stop answering anyone, which is a baffling failure.
    #[test]
    fn an_egress_only_policy_keeps_the_target_answerable() {
        let rules = compile(
            &[egress("web", &["api"])],
            &app_ips(),
            &no_ingress(),
            &no_moves(),
        );
        assert!(
            rules.contains("pass in quick inet from any to 100.64.2.1"),
            "inbound stays open, and stateful so replies match state: {rules}"
        );

        // …but never at the expense of another policy that locked the same App down.
        let both = compile(
            &[egress("web", &["api"]), inbound("web", &["api"])],
            &app_ips(),
            &no_ingress(),
            &no_moves(),
        );
        assert!(
            !both.contains("pass in quick inet from any to 100.64.2.1"),
            "an egress policy must not re-open an App another policy denies: {both}"
        );
    }

    /// Both directions on one object, which is the shape most real policies want.
    #[test]
    fn a_policy_can_restrict_both_directions_at_once() {
        let p = Policy {
            target: "web".into(),
            allow_from: Some(vec!["api".into()]),
            allow_to: Some(vec!["cache".into()]),
        };
        let rules = compile(&[p], &app_ips(), &no_ingress(), &no_moves());
        assert!(rules.contains("pass in quick inet proto tcp from 100.64.1.3 to 100.64.2.1"));
        assert!(rules.contains("pass out quick inet from 100.64.2.1 to 100.64.3.7"));
        assert!(rules.contains("block drop in quick inet proto udp from any to 100.64.2.1"));
        assert!(
            rules.contains("block drop out quick inet proto udp from 100.64.2.1 to 100.64.0.0/10")
        );
    }

    /// Two policies naming the same App must COMPOSE, not shadow each other.
    ///
    /// Rules are emitted `quick` — first match wins — so without merging, the first
    /// policy's default-deny sits above the second policy's passes and the second policy
    /// silently does nothing. That is the worst shape of firewall bug: the object exists,
    /// `fleet get` shows it, and it enforces the opposite of what it says.
    #[test]
    fn two_policies_on_one_app_are_additive() {
        let rules = compile(
            &[inbound("db", &["api"]), inbound("db", &["web"])],
            &app_ips(),
            &no_ingress(),
            &no_moves(),
        );
        assert!(
            rules.contains("pass in quick inet proto tcp from 100.64.1.3 to 100.64.0.5 flags S/SA"),
            "api keeps its grant: {rules}"
        );
        assert!(
            rules.contains("pass in quick inet proto tcp from 100.64.2.1 to 100.64.0.5 flags S/SA"),
            "and web's grant is not shadowed by the first policy's deny: {rules}"
        );
        // One deny for the target, not one per policy, and it comes after both passes.
        let deny = "block drop in quick inet proto tcp from any to 100.64.0.5 flags S/SA";
        assert_eq!(rules.matches(deny).count(), 1);
        assert!(rules.find(deny).unwrap() > rules.find("from 100.64.2.1 to 100.64.0.5").unwrap());
    }

    /// The same for the two directions arriving on separate objects.
    #[test]
    fn inbound_and_egress_policies_for_one_app_combine() {
        let rules = compile(
            &[inbound("web", &["api"]), egress("web", &["db"])],
            &app_ips(),
            &no_ingress(),
            &no_moves(),
        );
        assert!(rules.contains("pass in quick inet proto tcp from 100.64.1.3 to 100.64.2.1"));
        assert!(rules.contains("pass out quick inet from 100.64.2.1 to 100.64.0.5"));
        assert!(
            !rules.contains("pass in quick inet from any to 100.64.2.1"),
            "inbound is restricted here, so the egress side must not re-open it: {rules}"
        );
    }

    /// An `Ingress` publishes a port to the world, so a policy must not make the App
    /// unreachable through it. Without this, adding a `NetworkPolicy` to an
    /// Ingress-exposed App took it off the internet with no error anywhere — the gateway
    /// proxies from the agent, so its connections carry the node's address and match no
    /// allow-list.
    #[test]
    fn an_ingress_published_port_stays_reachable_through_a_policy() {
        let exposed: BTreeMap<String, Vec<u16>> = [("db".to_string(), vec![5432])].into();
        let rules = compile(
            &[inbound("db", &["api"])],
            &app_ips(),
            &exposed,
            &no_moves(),
        );

        // The published port is open to anyone…
        assert!(rules
            .contains("pass in quick inet proto tcp from any to 100.64.0.5 port 5432 flags S/SA"));
        assert!(rules.contains("pass in quick inet proto udp from any to 100.64.0.5 port 5432"));
        // …and it is granted BEFORE the deny, or `quick` would never reach it.
        let grant = rules.find("port 5432").unwrap();
        let deny = rules.find("block drop in quick inet proto tcp").unwrap();
        assert!(
            grant < deny,
            "the Ingress grant must precede the deny:\n{rules}"
        );
        // The policy still applies to everything else about the App.
        assert!(
            rules.contains("block drop in quick inet proto tcp from any to 100.64.0.5 flags S/SA")
        );
    }

    /// The grant is scoped to the published port — the rest of the App stays protected, so
    /// exposing one port is not exposing the workload.
    #[test]
    fn only_the_published_port_is_granted() {
        let exposed: BTreeMap<String, Vec<u16>> = [("db".to_string(), vec![5432])].into();
        let rules = compile(
            &[inbound("db", &["api"])],
            &app_ips(),
            &exposed,
            &no_moves(),
        );
        assert_eq!(
            rules.matches("port 5432").count(),
            2, // tcp + udp
            "one grant per protocol, for the published port only"
        );
        assert!(!rules.contains("port 9999"));

        // And an App with no Ingress gets no such grant at all.
        let plain = compile(
            &[inbound("db", &["api"])],
            &app_ips(),
            &no_ingress(),
            &no_moves(),
        );
        assert!(!plain.contains("from any to 100.64.0.5 port"));
    }

    fn ids() -> Vec<Identity> {
        vec![
            Identity {
                uid: 21002,
                ip: "100.64.0.2".into(),
            },
            Identity {
                uid: 21003,
                ip: "100.64.0.3".into(),
            },
        ]
    }

    /// The rule that turns a sandbox's address from a request into a fact.
    ///
    /// Everything else in this file matches on a source address, so all of it rests on a
    /// sandbox being unable to use an address that isn't its own. The bind interposer only
    /// *asks*; pf keyed on the uid is what enforces, because a workload can change its
    /// dylib, its environment and which libc call it makes, but not the uid it runs as.
    #[test]
    fn a_sandbox_may_only_send_from_its_own_address() {
        let rules = identity_rules(&ids(), "100.64.0.0/10", 51820);
        assert!(rules
            .contains("block drop out quick inet from ! 100.64.0.2 to 100.64.0.0/10 user 21002"));
        assert!(rules
            .contains("block drop out quick inet from ! 100.64.0.3 to 100.64.0.0/10 user 21003"));
    }

    /// The receiving direction must NOT be enforced this way, and this pins that.
    ///
    /// `block drop in ... to <ip> user != <uid>` looks like the obvious mirror, and it
    /// passes on UDP — but on a real node it drops the legitimate owner's TCP too. A SYN
    /// arrives before any connection exists, so pf has no socket whose owner it can
    /// resolve, the `!=` matches, and every inbound connection to every sandbox is
    /// refused. Emitting one would take a whole cluster's services offline.
    #[test]
    fn no_inbound_rule_is_emitted_for_identity() {
        let rules = identity_rules(&ids(), "100.64.0.0/10", 51820);
        assert!(
            !rules.contains(" in "),
            "identity is enforced on the sending side only: {rules}"
        );
        assert_eq!(
            rules.lines().count(),
            6,
            "three per sandbox: anti-spoof, the overlay-port block, and the state-recording \
             pass — all outbound"
        );
        assert!(
            rules.lines().all(|l| l.contains(" out ")),
            "every identity rule is outbound: {rules}"
        );
        // The third one passes, so be explicit that it is a record and not a grant: it must
        // never be `quick`, or it would override the two blocks above it.
        for l in rules.lines().filter(|l| l.starts_with("pass ")) {
            assert!(
                !l.contains("quick"),
                "the state-recording pass must not be quick, or it overrides the blocks: {l}"
            );
            assert!(l.contains("keep state"), "it exists to create state: {l}");
        }
    }

    /// The SEND rule is scoped to the overlay: traffic leaving the cluster is sourced from
    /// the node's own address by the route, so demanding a sandbox address there would
    /// break egress. (The receive rule needs no scope — the address is the scope.)
    #[test]
    fn the_send_rule_never_touches_traffic_leaving_the_cluster() {
        for line in identity_rules(&ids(), "100.64.0.0/10", 51820)
            .lines()
            // The anti-spoof rules specifically. The overlay-port block is also outbound and
            // deliberately NOT overlay-scoped — that port lives on the node's physical
            // address, which is the whole reason it needs its own rule.
            .filter(|l| l.contains("from ! "))
        {
            // The label is the last thing on the line and says nothing about scope; strip it
            // so this still checks that the rule ENDS at the overlay scope rather than
            // merely mentioning it somewhere.
            let scope = line.split(" label \"").next().unwrap_or(line);
            assert!(
                scope.ends_with("to 100.64.0.0/10 user 21002")
                    || scope.ends_with("to 100.64.0.0/10 user 21003"),
                "every outbound identity rule must be scoped to the overlay: {line}"
            );
        }
    }

    /// The identity rules must come FIRST. They are `quick`, and a policy's own `pass`
    /// rules name the very addresses an attacker would forge or bind — so ordered the
    /// other way, the forged packet would be admitted by the grant it was imitating.
    #[test]
    fn identity_rules_precede_every_policy_rule() {
        let mut all = identity_rules(&ids(), "100.64.0.0/10", 51820);
        all.push_str(&compile(
            &[egress("web", &["api"])],
            &app_ips(),
            &no_ingress(),
            &no_moves(),
        ));
        // Compared by line, and ignoring identity's own state-recording pass — that one is
        // part of identity, not one of the policy passes this is about, and it is not `quick`
        // so it overrides nothing.
        let lines: Vec<&str> = all.lines().collect();
        let last_block = lines
            .iter()
            .rposition(|l| l.contains("from ! ") || l.contains("user != "))
            .expect("an anti-spoof rule");
        let first_policy_pass = lines
            .iter()
            .position(|l| l.starts_with("pass ") && !l.contains("label \"fleetid-"))
            .expect("a policy pass");
        assert!(
            last_block < first_policy_pass,
            "identity enforcement must precede the passes it protects:\n{all}"
        );
    }

    /// **No sandbox may talk to the overlay's own UDP socket.**
    ///
    /// The overlay authenticates a datagram only by the `/24` of the peer it arrived from,
    /// which a *co-located* sandbox satisfies trivially: it can inject a packet sourced from
    /// a neighbour's address, and a forwarded packet has no local socket for pf to attribute,
    /// so the forged source is then admitted by whatever `pass` rule names it. The anti-spoof
    /// rule does not cover this — it is scoped to overlay destinations and the overlay port
    /// sits on the node's physical address. Only the agent (root) has any business here.
    #[test]
    fn a_sandbox_cannot_reach_the_overlay_socket() {
        let rules = identity_rules(&ids(), "100.64.0.0/10", 51820);
        for uid in [21002, 21003] {
            assert!(
                rules.contains(&format!(
                    "block drop out quick proto udp to any port 51820 user {uid}\n"
                )),
                "uid {uid} can still reach the overlay port:\n{rules}"
            );
        }
    }

    /// Before the overlay has published its endpoint there is no port to block, and guessing
    /// one would emit a rule against an unrelated service. The port is ephemeral, so 0 means
    /// "not known yet" — and nothing can be reached through an overlay that isn't up.
    #[test]
    fn no_overlay_rule_before_the_port_is_known() {
        let rules = identity_rules(&ids(), "100.64.0.0/10", 0);
        assert!(!rules.contains("proto udp"), "{rules}");
        // The anti-spoof rules still stand — they never depended on the overlay being up.
        assert!(rules.contains("from ! "), "{rules}");
    }

    /// A malformed address never reaches the ruleset — same rule as everywhere else here,
    /// and it matters more: these are emitted for every sandbox on the node.
    #[test]
    fn identity_rules_skip_a_bad_address() {
        let bad = vec![Identity {
            uid: 21002,
            ip: "not-an-ip\nblock drop in all".into(),
        }];
        assert_eq!(identity_rules(&bad, "100.64.0.0/10", 51820), "");
    }

    /// **The ruleset must actually parse.** String assertions prove we wrote the words we
    /// meant; only pf can say whether it would load. A syntax error here fails silently in
    /// production — `pfctl -f` rejects the file and the node keeps its previous rules, so a
    /// policy change appears to apply and enforces nothing.
    #[test]
    fn the_generated_ruleset_is_valid_pf() {
        let policies = vec![
            inbound("db", &["api"]),
            egress("web", &["api", "cache"]),
            Policy {
                target: "cache".into(),
                allow_from: Some(vec!["web".into()]),
                allow_to: Some(vec![]),
            },
        ];
        // Include an Ingress grant, so the port-matching rules are parsed too.
        let exposed: BTreeMap<String, Vec<u16>> = [("db".to_string(), vec![5432, 5433])].into();
        let rules = format!(
            "{}{}",
            identity_rules(&ids(), "100.64.0.0/10", 51820),
            compile(&policies, &app_ips(), &exposed, &no_moves())
        );
        // (see `translation_is_spliced_before_the_filter_section` for the ordering rule)
        // Exactly what `apply` loads, spliced the same way — including redirects, so this
        // also proves translation lands in a section pf accepts. Appending them alongside
        // the filter rules would make pfctl reject the whole ruleset, which reads as "policy
        // applied" while enforcing nothing.
        let translation = crate::listenport::redirect_rules(
            &[(
                "web-1".to_string(),
                ("100.64.5.7".to_string(), {
                    let mut a = crate::listenport::Assignment::default();
                    a.moved.insert(8080, 20000);
                    a
                }),
            )]
            .into_iter()
            .collect(),
        );
        let base = std::fs::read_to_string("/etc/pf.conf").unwrap_or_default();
        let combined = compose(&base, &translation, &rules);

        let mut child = match Command::new("pfctl")
            .args(["-n", "-f", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return, // no pfctl (not macOS): nothing to check
        };
        child
            .stdin
            .take()
            .unwrap()
            .write_all(combined.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "pf rejected the generated ruleset:\n{}\n--- rules ---\n{rules}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn non_ip_addresses_never_reach_the_ruleset() {
        // A hostile/malformed Service endpoint address must not be interpolated into a rule.
        // The dangerous case is a newline that would inject arbitrary pf statements into the
        // root-loaded config; a plain hostname or empty string is dropped for the same reason.
        let app_ips: BTreeMap<String, Vec<String>> = [
            (
                "db".to_string(),
                vec![
                    "100.64.0.5".to_string(),
                    "any\nblock drop in all".to_string(), // injection attempt
                    "evil.example.com".to_string(),       // not an IP
                    String::new(),                        // empty
                ],
            ),
            ("api".to_string(), vec!["10.0.0.9\npass in all".to_string()]),
        ]
        .into();
        let rules = compile(
            &[inbound("db", &["api"])],
            &app_ips,
            &no_ingress(),
            &no_moves(),
        );

        // Only the one valid IP target produces rules.
        assert!(
            rules.contains("block drop in quick inet proto tcp from any to 100.64.0.5 flags S/SA")
        );
        // No injected statement survived, and no non-IP token appears anywhere.
        assert!(!rules.contains("block drop in all"));
        assert!(!rules.contains("pass in all"));
        assert!(!rules.contains("evil.example.com"));
        // The malicious source IP-with-newline was dropped, so `db` has no pass rule at all.
        assert!(!rules.contains("pass in quick"));
        // Every emitted line is a well-formed single pf statement (no smuggled newlines).
        for line in rules.lines() {
            assert!(
                line.starts_with("pass ") || line.starts_with("block drop "),
                "unexpected line in ruleset: {line:?}"
            );
        }
    }
}
