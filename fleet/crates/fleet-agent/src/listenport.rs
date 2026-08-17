//! Private listen ports for replicas that bind their own sockets.
//!
//! # The gap this closes
//!
//! A workload the bind interposer cannot reach **cannot listen at all** under the default
//! arrangement. Where the agent manages listening, dsbx binds each published port on the
//! replica's own address and the profile then denies the process *every* IP bind — so the
//! only route to a listening socket is the handover, and the handover arrives through the
//! injected dylib. macOS strips `DYLD_INSERT_LIBRARIES` from any binary carrying the
//! `restricted` flag, and the stripped environment is inherited by everything that binary
//! goes on to exec, so a replica whose entrypoint is a system shell has no interposer
//! anywhere in its process tree. Its `bind` returns `EPERM` and it never serves.
//!
//! An App declares `listenMode: self` for that case. The replica then binds for itself, and
//! this module is what makes doing so safe.
//!
//! # Why a private port is what makes it safe
//!
//! Seatbelt can restrict which **port** a process binds, but not which **address** — its
//! `local ip` filter takes only `*` or `localhost`, and `localhost` means any address the
//! machine holds. So a replica allowed to bind its port can bind it on the wildcard, and
//! would collect traffic for that port on every address the node has, its neighbours'
//! included.
//!
//! Giving it a port **no one else on the node uses** removes the reach without needing the
//! address filter that does not exist: the wildcard bind is real, but nothing else is
//! addressed to that number. Its published port is redirected to the private one, so callers
//! are unaffected and two replicas publishing `8080` never meet:
//!
//! ```text
//! rdr inet proto tcp from any to <replica IP> port <published> -> <replica IP> port <private>
//! ```
//!
//! The wildcard bind is unavoidable, so the private port is live on every address the node
//! holds. [`confine_rules`] bounds that with pf — the port is reachable only within the
//! overlay range and on loopback, not from the LAN (verified on a live node). What remains is
//! narrower but real: the replica holds that port number against the whole machine, and the
//! confinement is a pf rule rather than something the kernel refuses outright the way it
//! refuses a bind under handover. Hence opt-in per App.
//!
//! # Why the default is untouched
//!
//! A replica in handover mode is not given a private port, is not redirected, and is not told
//! anything. It publishes and binds the same port exactly as before. Two of them publishing
//! `8080` never contended in the first place — they bind different addresses
//! (`100.64.5.3:8080`, `100.64.5.4:8080`) — so there is nothing here for them to need.

use std::collections::{BTreeMap, BTreeSet};

/// Ports handed out when a published one is already taken.
///
/// Chosen above the ephemeral range macOS allocates from (49152+ is left alone) and well
/// clear of anything a workload is likely to publish.
const RELOCATE_BASE: u16 = 20000;
const RELOCATE_TOP: u16 = 20999;

/// One sandbox's published ports and where they actually listen.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Assignment {
    /// Published port -> listen port. Only entries where the two differ are recorded; an
    /// empty map means the sandbox listens exactly where it publishes and needs no redirect
    /// and no notification.
    pub moved: BTreeMap<u16, u16>,
}

impl Assignment {
    /// The port this sandbox should listen on for `published`.
    pub fn listen_port(&self, published: u16) -> u16 {
        self.moved.get(&published).copied().unwrap_or(published)
    }

    pub fn is_empty(&self) -> bool {
        self.moved.is_empty()
    }
}

/// One replica on the node, as far as listening is concerned.
#[derive(Clone, Debug)]
pub struct Replica {
    pub name: String,
    pub published: Vec<u16>,
    /// Whether it binds its own sockets (`listenMode: self`) and therefore needs a port
    /// nothing else on the node uses.
    pub binds_own: bool,
}

/// Allocate a private port for every published port of every replica that binds its own
/// sockets. Replicas that receive a handover are left out entirely.
///
/// Allocation is by **name order**, which is what makes it stable. Deciding from what is
/// currently running would flap: a replica that restarts is briefly absent, a reconcile
/// landing in that window would hand its port elsewhere, and both replicas would be recreated
/// — one to take the port, one to give it back. Name order does not move when the cluster
/// does, so a replica's private port is the same on every reconcile and across an agent
/// restart, with nothing stored to remember it.
pub fn assign(replicas: &[Replica]) -> BTreeMap<String, Assignment> {
    let mut out: BTreeMap<String, Assignment> = BTreeMap::new();
    // Ports that must not be handed out: everything any replica on this node publishes,
    // since a private port landing on one would recreate the collision it exists to avoid.
    let published: BTreeSet<u16> = replicas
        .iter()
        .flat_map(|r| r.published.iter().copied())
        .collect();
    let mut taken: BTreeSet<u16> = BTreeSet::new();
    let mut next = RELOCATE_BASE;

    let mut replicas: Vec<&Replica> = replicas.iter().collect();
    replicas.sort_by(|a, b| a.name.cmp(&b.name));

    for r in replicas {
        if !r.binds_own {
            continue;
        }
        let mut a = Assignment::default();
        for &p in &r.published {
            if p == 0 {
                continue;
            }
            let mut chosen = None;
            while next <= RELOCATE_TOP {
                let c = next;
                next += 1;
                if !taken.contains(&c) && !published.contains(&c) {
                    chosen = Some(c);
                    break;
                }
            }
            // Exhausted. Leaving the port unmapped is the honest outcome: the replica is
            // granted its published port instead, which may collide with a neighbour and say
            // so, rather than being silently given a port another replica already holds.
            if let Some(c) = chosen {
                taken.insert(c);
                a.moved.insert(p, c);
            }
        }
        if !a.is_empty() {
            out.insert(r.name.clone(), a);
        }
    }
    out
}

/// pf redirect rules sending a sandbox's published port to the port it listens on.
///
/// Emitted per sandbox address, and only for ports that actually moved.
///
/// The redirect keeps the **address** and changes only the port, which is what lets one rule
/// serve both kinds of workload: one that binds its own address is found there, and one that
/// binds the wildcard is covered too, since the wildcard includes that address. Redirecting
/// to `127.0.0.1` instead would break the first kind.
pub fn redirect_rules(assignments: &BTreeMap<String, (String, Assignment)>) -> String {
    let mut s = String::new();
    for (ip, a) in assignments.values() {
        for (published, listen) in &a.moved {
            for proto in ["tcp", "udp"] {
                s.push_str(&format!(
                    "rdr inet proto {proto} from any to {ip} port {published} -> {ip} port {listen}\n"
                ));
            }
        }
    }
    s
}

/// Filter rules confining each private port to the addresses it is meant to be reached on.
///
/// The profile can restrict which **port** a replica binds but not which **address**, so it
/// binds the wildcard and is therefore reachable on its private port at every address its node
/// holds — the LAN address included. Nothing there is *its* traffic; it is simply exposure the
/// handover never had.
///
/// pf can express what Seatbelt cannot, because it sees the destination. Traffic that arrived
/// for this replica has already been redirected to its overlay address by the time a filter
/// rule runs (translation happens first on the way in), so anything still addressed elsewhere
/// on that port was never meant for it and is dropped.
///
/// Loopback stays permitted: a workload connecting to its own service on `127.0.0.1` is
/// ordinary, and nothing outside the machine can reach that address anyway.
pub fn confine_rules(
    assignments: &BTreeMap<String, (String, Assignment)>,
    overlay_cidr: &str,
) -> String {
    let ports: BTreeSet<u16> = assignments
        .values()
        .flat_map(|(_, a)| a.moved.values().copied())
        .collect();
    if ports.is_empty() {
        return String::new();
    }
    // Declared here rather than assumed to exist: this ruleset is appended to whatever the
    // system config already is, and cannot rely on anything being defined for it.
    let mut s = format!("table <fleetlisten> const {{ {overlay_cidr}, 127.0.0.0/8 }}\n");
    for port in ports {
        for proto in ["tcp", "udp"] {
            s.push_str(&format!(
                "block drop in quick inet proto {proto} from any to ! <fleetlisten> port {port}\n"
            ));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handover(name: &str, ports: &[u16]) -> Replica {
        Replica {
            name: name.into(),
            published: ports.to_vec(),
            binds_own: false,
        }
    }
    fn own(name: &str, ports: &[u16]) -> Replica {
        Replica {
            name: name.into(),
            published: ports.to_vec(),
            binds_own: true,
        }
    }

    /// The default costs nothing: a node of handover replicas gets no private ports and no
    /// redirects, however many of them publish the same number. This is the property that
    /// keeps the change invisible to every cluster that does not ask for it.
    #[test]
    fn handover_replicas_are_never_given_a_private_port() {
        let a = assign(&[
            handover("web-0", &[8080]),
            handover("web-1", &[8080]),
            handover("api-0", &[8080]),
        ]);
        assert!(a.is_empty(), "nothing should have been allocated: {a:?}");
        assert_eq!(redirect_rules(&BTreeMap::new()), "");
    }

    /// A replica that binds its own sockets always gets a private port — not only when it
    /// contends. Its published port is not bindable by it at all, so there is nothing for it
    /// to keep.
    #[test]
    fn a_self_binding_replica_always_gets_a_private_port() {
        let a = assign(&[own("web-0", &[8080])]);
        let to = a["web-0"].moved[&8080];
        assert!(
            (RELOCATE_BASE..=RELOCATE_TOP).contains(&to),
            "allocated {to}, outside the private range"
        );
    }

    /// The point of the whole thing: two of them on one node must not share a port.
    #[test]
    fn two_self_binding_replicas_never_share_a_port() {
        let a = assign(&[own("web-0", &[8080]), own("web-1", &[8080])]);
        assert_ne!(a["web-0"].moved[&8080], a["web-1"].moved[&8080]);
    }

    /// A private port must never land on a port some replica publishes, or the wildcard bind
    /// it permits would collect that replica's traffic — exactly what the allocation is for.
    #[test]
    fn a_private_port_never_lands_on_a_published_one() {
        let a = assign(&[
            own("a", &[8080]),
            own("b", &[8081]),
            handover("c", &[RELOCATE_BASE]),
            handover("d", &[RELOCATE_BASE + 1]),
        ]);
        for r in ["a", "b"] {
            for to in a[r].moved.values() {
                assert!(
                    *to != RELOCATE_BASE && *to != RELOCATE_BASE + 1,
                    "{r} was given {to}, which a replica on this node publishes"
                );
            }
        }
    }

    /// Stability: the allocation must not depend on the order it is handed, or on which
    /// replica happens to be running. Anything else recreates sandboxes for no reason.
    #[test]
    fn the_allocation_does_not_depend_on_input_order() {
        let x = assign(&[
            own("web-0", &[8080]),
            own("api-0", &[8080]),
            own("db-0", &[5432]),
        ]);
        let y = assign(&[
            own("db-0", &[5432]),
            own("web-0", &[8080]),
            own("api-0", &[8080]),
        ]);
        assert_eq!(x, y);
    }

    /// Adding a replica must not move one whose name sorts before it.
    #[test]
    fn adding_a_later_named_replica_disturbs_nothing() {
        let before = assign(&[own("web-0", &[8080])]);
        let after = assign(&[own("web-0", &[8080]), own("web-1", &[8080])]);
        assert_eq!(before.get("web-0"), after.get("web-0"));
    }

    #[test]
    fn each_published_port_gets_its_own() {
        let a = assign(&[own("multi", &[80, 443])]);
        let m = &a["multi"].moved;
        assert_eq!(m.len(), 2);
        assert_ne!(m[&80], m[&443]);
    }

    #[test]
    fn listen_port_falls_back_to_the_published_one() {
        let a = Assignment::default();
        assert_eq!(a.listen_port(8080), 8080);
        let mut b = Assignment::default();
        b.moved.insert(8080, 20000);
        assert_eq!(b.listen_port(8080), 20000);
        assert_eq!(b.listen_port(9090), 9090);
    }

    /// The redirect keeps the address and changes only the port. Sending it to loopback
    /// instead would make every replica's published port resolve to the same place.
    #[test]
    fn rules_redirect_the_port_and_keep_the_address() {
        let mut m = BTreeMap::new();
        let mut a = Assignment::default();
        a.moved.insert(8080, 20000);
        m.insert("web-1".to_string(), ("100.64.5.7".to_string(), a));
        let rules = redirect_rules(&m);
        assert!(rules.contains(
            "rdr inet proto tcp from any to 100.64.5.7 port 8080 -> 100.64.5.7 port 20000"
        ));
        assert!(rules.contains("proto udp"), "UDP services exist too");
        assert!(!rules.contains("127.0.0.1"));
    }

    /// The private port must be reachable where the replica lives and nowhere else — the
    /// wildcard bind is unavoidable, so pf is what bounds it.
    #[test]
    fn a_private_port_is_confined_to_the_overlay_and_loopback() {
        let mut m = BTreeMap::new();
        let mut a = Assignment::default();
        a.moved.insert(8080, 20000);
        m.insert("web-1".to_string(), ("100.64.5.7".to_string(), a));
        let rules = confine_rules(&m, "100.64.0.0/10");
        assert!(rules.contains("table <fleetlisten> const { 100.64.0.0/10, 127.0.0.0/8 }"));
        assert!(rules
            .contains("block drop in quick inet proto tcp from any to ! <fleetlisten> port 20000"));
        assert!(rules.contains("proto udp"), "UDP services exist too");
    }

    /// Nothing in `self` mode means nothing to confine — and, importantly, no table
    /// declaration left in a ruleset that has no use for it.
    #[test]
    fn nothing_private_means_no_confinement_rules() {
        assert_eq!(confine_rules(&BTreeMap::new(), "100.64.0.0/10"), "");
        let mut m = BTreeMap::new();
        m.insert(
            "web".to_string(),
            ("100.64.5.3".to_string(), Assignment::default()),
        );
        assert_eq!(confine_rules(&m, "100.64.0.0/10"), "");
    }

    /// One rule per port, not one per replica: two replicas that were given different private
    /// ports need two, and a port is never confined twice.
    #[test]
    fn each_private_port_is_confined_once() {
        let mut m = BTreeMap::new();
        for (i, (name, ip, port)) in [("a", "100.64.5.3", 20000u16), ("b", "100.64.5.4", 20001)]
            .iter()
            .enumerate()
        {
            let mut a = Assignment::default();
            a.moved.insert(8080 + i as u16, *port);
            m.insert(name.to_string(), (ip.to_string(), a));
        }
        let rules = confine_rules(&m, "100.64.0.0/10");
        assert_eq!(
            rules.matches("port 20000").count(),
            2,
            "tcp + udp, once each"
        );
        assert_eq!(rules.matches("port 20001").count(), 2);
        assert_eq!(
            rules.matches("table <fleetlisten>").count(),
            1,
            "the table is declared exactly once, however many ports use it"
        );
        assert_eq!(
            rules.matches("! <fleetlisten>").count(),
            4,
            "and referenced by every rule: two ports, two protocols"
        );
    }

    #[test]
    fn port_zero_is_ignored() {
        let a = assign(&[own("a", &[0])]);
        assert!(a.is_empty(), "port 0 publishes nothing");
    }
}
