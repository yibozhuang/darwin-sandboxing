// SPDX-License-Identifier: MIT

//! Per-sandbox IP allocation from the node's `/24` (docs/networking.md, "L0 · Addressing"). Each
//! sandbox gets a stable IP in its node's subnet, aliased locally, and passed to
//! dsbx as `DSBX_BIND_IP` — the bind() interposer then makes the app bind that IP,
//! so many sandboxes co-locate on standard ports without collision. Aliases are on
//! `lo0` for now (intra-node reach); the overlay (step 3) makes them fleet-routable.
//! Allocation is node-local and coordination-free within the CP-assigned subnet.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

#[derive(Default)]
pub struct SandboxIp {
    base: Option<String>,               // "100.64.5" from the node's 100.64.5.0/24
    assigned: BTreeMap<String, String>, // sandbox name -> ip
    used: BTreeSet<u8>,                 // host octets in use (2..=254)
    applied: BTreeSet<String>,          // IPs currently aliased on lo0
}

impl SandboxIp {
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the node's subnet: `"100.64.5.0/24"` -> base `"100.64.5"`.
    pub fn set_subnet(&mut self, cidr: &str) {
        self.base = cidr.strip_suffix(".0/24").map(String::from);
    }

    /// Keep running identities reserved until the runtime confirms they have stopped,
    /// including replicas that are no longer desired. Assign the remaining slots to new ones.
    pub fn reconcile(&mut self, desired: &BTreeSet<String>, running: &BTreeSet<String>) {
        let gone: Vec<String> = self
            .assigned
            .keys()
            .filter(|s| !desired.contains(*s) && !running.contains(*s))
            .cloned()
            .collect();
        for s in gone {
            if let Some(ip) = self.assigned.remove(&s) {
                if let Some(h) = host_octet(&ip) {
                    self.used.remove(&h);
                }
            }
        }
        let Some(base) = self.base.clone() else {
            return; // no subnet yet
        };
        for s in desired {
            if self.assigned.contains_key(s) {
                continue;
            }
            if let Some(h) = (2u8..=254).find(|h| !self.used.contains(h)) {
                self.used.insert(h);
                self.assigned.insert(s.clone(), format!("{base}.{h}"));
            }
        }
    }

    /// Adopt an already-running sandbox's existing IP so a restart doesn't renumber it. The
    /// allocator is in-memory, so after an agent restart it starts empty; seeding it from what
    /// the surviving (detached) sandboxes are actually bound to keeps their IP — and thus their
    /// host alias and reported Service endpoint — stable. No-op if the name or octet is already
    /// taken. Call before `reconcile`.
    pub fn seed(&mut self, sandbox: &str, ip: &str) {
        if self.assigned.contains_key(sandbox) {
            return;
        }
        // Only adopt IPs from this node's subnet; ignore anything else (stale/foreign).
        if let Some(base) = &self.base {
            if !ip.starts_with(&format!("{base}.")) {
                return;
            }
        }
        if let Some(h) = host_octet(ip) {
            if self.used.insert(h) {
                self.assigned.insert(sandbox.to_string(), ip.to_string());
            }
        }
    }

    pub fn ip(&self, sandbox: &str) -> Option<&String> {
        self.assigned.get(sandbox)
    }

    /// A root launch must have an allocated identity; missing capacity is not a reason
    /// to run a workload as the launcher or omit its listener restrictions.
    pub fn uid(&self, sandbox: &str) -> anyhow::Result<u32> {
        self.ip(sandbox)
            .and_then(|ip| uid_for(ip))
            .ok_or_else(|| anyhow::anyhow!("no sandbox address available for {sandbox}"))
    }

    /// The current sandbox -> IP map (reported in the heartbeat so the control plane
    /// can build service endpoints from routable per-sandbox IPs).
    pub fn assignments(&self) -> BTreeMap<String, String> {
        self.assigned.clone()
    }

    /// Alias assigned IPs on lo0, remove aliases for freed ones (root; no-op
    /// otherwise, so unprivileged dev still runs — just without real binding).
    pub fn apply(&mut self) {
        if !keg::network::is_root() {
            return;
        }
        let cur: BTreeSet<String> = self.assigned.values().cloned().collect();
        for ip in self.applied.difference(&cur) {
            let _ = alias(ip, false);
        }
        for ip in &cur {
            let _ = alias(ip, true);
        }
        self.applied = cur;
    }

    /// Remove all aliases (call on agent shutdown).
    pub fn teardown(&mut self) {
        if keg::network::is_root() {
            for ip in &self.applied {
                let _ = alias(ip, false);
            }
            self.applied.clear();
        }
    }
}

fn host_octet(ip: &str) -> Option<u8> {
    ip.rsplit('.').next()?.parse().ok()
}

/// Where per-sandbox uids start. Above any real account and below the 500-range macOS
/// assigns to humans, so a sandbox uid can never collide with a person's.
const UID_BASE: u32 = 21000;

/// The uid a sandbox with this IP runs as — **derived from the address, not allocated**.
///
/// The pairing has to be one-to-one for the anti-spoof rule to mean anything: pf enforces
/// "uid U may only send from address X", so if two sandboxes ever shared a uid they could
/// forge each other freely, and if a uid drifted from its address the sandbox would be cut
/// off from the network. Deriving one from the other makes both impossible by construction
/// — no allocator to keep in step, no state to rebuild after an agent restart, and the
/// uniqueness follows from the host octet's, which is already unique per node.
///
/// Node-local by nature: two sandboxes on different nodes may share a uid, which costs
/// nothing because pf rules are per-node too.
pub fn uid_for(ip: &str) -> Option<u32> {
    host_octet(ip).map(|h| UID_BASE + h as u32)
}

/// The inverse of [`uid_for`]: which address in `net`'s `/24` a uid belongs to.
///
/// Exists because the pairing is a derivation rather than an allocation, so it runs both
/// ways with nothing stored. The overlay uses it to recover a sandbox's address after
/// identifying the uid that owns a flow, for traffic that left the workload without its
/// address on it (see [`crate::flowattr`]).
///
/// `None` for anything outside the sandbox range — the host octet has to land in 1..=254,
/// which also means an arbitrary uid seen on the node (a system daemon, the agent itself)
/// cannot be mistaken for a sandbox.
pub fn ip_for_uid(uid: u32, net: std::net::Ipv4Addr) -> Option<std::net::Ipv4Addr> {
    let host = uid.checked_sub(UID_BASE)?;
    if !(1..=254).contains(&host) {
        return None;
    }
    let [a, b, c, _] = net.octets();
    Some(std::net::Ipv4Addr::new(a, b, c, host as u8))
}

fn alias(ip: &str, add: bool) -> std::io::Result<std::process::ExitStatus> {
    let mut c = Command::new("ifconfig");
    c.arg("lo0")
        .arg(if add { "alias" } else { "-alias" })
        .arg(ip);
    if add {
        c.arg("up");
    }
    c.stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn allocates_stable_ips_in_subnet_and_frees() {
        let mut a = SandboxIp::new();
        a.set_subnet("100.64.5.0/24");
        a.reconcile(&set(&["web-0", "web-1"]), &BTreeSet::new());
        let ip0 = a.ip("web-0").unwrap().clone();
        assert!(ip0.starts_with("100.64.5."));
        assert_ne!(a.ip("web-0"), a.ip("web-1"), "distinct IPs");

        // stable across reconciles
        a.reconcile(&set(&["web-0", "web-1"]), &BTreeSet::new());
        assert_eq!(a.ip("web-0"), Some(&ip0));

        // free web-0 -> its octet is reusable
        a.reconcile(&set(&["web-1"]), &BTreeSet::new());
        assert!(a.ip("web-0").is_none());
        a.reconcile(&set(&["web-1", "web-2"]), &BTreeSet::new());
        assert!(a.ip("web-2").unwrap().starts_with("100.64.5."));
    }

    /// The uid must be a function of the address and nothing else. pf enforces "uid U may
    /// only send from address X", so two sandboxes sharing a uid could forge each other,
    /// and a uid that drifted from its address would cut its sandbox off the network.
    /// Deriving one from the other makes both impossible rather than merely unlikely.
    #[test]
    fn a_uid_is_derived_from_the_address_and_is_unique_per_node() {
        let mut a = SandboxIp::new();
        a.set_subnet("100.64.5.0/24");
        a.reconcile(&set(&["web-0", "web-1", "web-2"]), &BTreeSet::new());

        let uids: Vec<u32> = ["web-0", "web-1", "web-2"]
            .iter()
            .map(|r| uid_for(a.ip(r).unwrap()).unwrap())
            .collect();
        let mut sorted = uids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 3, "distinct sandboxes get distinct uids");
        assert!(uids.iter().all(|u| *u >= 21000), "above real accounts");

        // Stable: the same address always yields the same uid, on any pass and after any
        // restart, because there is no allocator state to rebuild.
        assert_eq!(uid_for("100.64.5.7"), Some(21007));
        assert_eq!(uid_for("100.64.9.7"), Some(21007), "node-local by nature");
        assert_eq!(uid_for("garbage"), None);
    }

    #[test]
    fn uid_and_ip_derive_from_each_other() {
        let net: std::net::Ipv4Addr = "100.64.5.1".parse().unwrap();
        for host in 1u8..=254 {
            let ip = format!("100.64.5.{host}");
            let uid = uid_for(&ip).unwrap();
            assert_eq!(
                ip_for_uid(uid, net).map(|a| a.to_string()),
                Some(ip.clone()),
                "round trip failed for {ip}"
            );
        }
        // Anything not in the sandbox range must not resolve to an address, or a uid that
        // merely exists on the node could be read as a sandbox identity.
        assert_eq!(ip_for_uid(0, net), None);
        assert_eq!(ip_for_uid(501, net), None, "a human's uid is not a sandbox");
        assert_eq!(
            ip_for_uid(UID_BASE, net),
            None,
            "host octet 0 is the network"
        );
        assert_eq!(ip_for_uid(UID_BASE + 255, net), None, "255 is broadcast");
    }

    #[test]
    fn no_subnet_no_assignment() {
        let mut a = SandboxIp::new();
        a.reconcile(&set(&["web-0"]), &BTreeSet::new());
        assert!(a.ip("web-0").is_none());
        assert!(a.uid("web-0").is_err());
    }

    #[test]
    fn exhausted_addresses_cannot_supply_a_launch_identity() {
        let mut a = SandboxIp::new();
        a.set_subnet("100.64.5.0/24");
        let desired = (0..254).map(|n| format!("app-{n:03}")).collect();
        a.reconcile(&desired, &BTreeSet::new());
        assert_eq!(
            a.assignments().len(),
            fleet_server::subnet::SANDBOX_CAPACITY
        );
        assert!(a.uid("app-252").is_ok());
        assert!(a.uid("app-253").is_err());
    }

    #[test]
    fn retiring_process_keeps_its_address_until_it_stops() {
        let mut a = SandboxIp::new();
        a.set_subnet("100.64.5.0/24");
        a.seed("old-0", "100.64.5.2");
        a.reconcile(&set(&["new-0"]), &set(&["old-0"]));
        assert_eq!(a.ip("old-0").map(String::as_str), Some("100.64.5.2"));
        assert_eq!(a.ip("new-0").map(String::as_str), Some("100.64.5.3"));
        assert_ne!(a.uid("old-0").unwrap(), a.uid("new-0").unwrap());
        a.reconcile(&set(&["new-0", "next-0"]), &set(&["new-0"]));
        assert!(a.ip("old-0").is_none());
        assert_eq!(a.ip("next-0").map(String::as_str), Some("100.64.5.2"));
    }

    #[test]
    fn seed_preserves_running_ip_across_restart() {
        // A fresh (post-restart) allocator would renumber survivors from the first free octet:
        // reconciling {app-a-0, app-b-0, app-c-0} alone would give app-c-0 `.4`. But app-c-0 is
        // actually bound to `.5` (something that took `.4` is now gone). Seeding from the
        // survivors' real IPs must keep them put.
        let mut a = SandboxIp::new();
        a.set_subnet("100.64.0.0/24");
        a.seed("app-a-0", "100.64.0.2");
        a.seed("app-b-0", "100.64.0.3");
        a.seed("app-c-0", "100.64.0.5");
        a.reconcile(&set(&["app-a-0", "app-b-0", "app-c-0"]), &BTreeSet::new());
        assert_eq!(a.ip("app-c-0"), Some(&"100.64.0.5".to_string()));
        // A genuinely new sandbox still gets the lowest free octet (`.4`).
        a.reconcile(
            &set(&["app-a-0", "app-b-0", "app-c-0", "new-0"]),
            &BTreeSet::new(),
        );
        assert_eq!(a.ip("new-0"), Some(&"100.64.0.4".to_string()));
    }

    #[test]
    fn seed_ignores_foreign_subnet_and_duplicates() {
        let mut a = SandboxIp::new();
        a.set_subnet("100.64.0.0/24");
        a.seed("x-0", "100.64.9.9"); // different subnet -> ignored
        assert!(a.ip("x-0").is_none());
        a.seed("y-0", "100.64.0.7");
        a.seed("y-0", "100.64.0.8"); // already assigned -> unchanged
        assert_eq!(a.ip("y-0"), Some(&"100.64.0.7".to_string()));
    }
}
