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

    /// Free IPs of gone sandboxes, assign stable IPs to new ones. Pure/testable.
    pub fn reconcile(&mut self, desired: &BTreeSet<String>) {
        let gone: Vec<String> = self
            .assigned
            .keys()
            .filter(|s| !desired.contains(*s))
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

    pub fn ip(&self, sandbox: &str) -> Option<&String> {
        self.assigned.get(sandbox)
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
        a.reconcile(&set(&["web-0", "web-1"]));
        let ip0 = a.ip("web-0").unwrap().clone();
        assert!(ip0.starts_with("100.64.5."));
        assert_ne!(a.ip("web-0"), a.ip("web-1"), "distinct IPs");

        // stable across reconciles
        a.reconcile(&set(&["web-0", "web-1"]));
        assert_eq!(a.ip("web-0"), Some(&ip0));

        // free web-0 -> its octet is reusable
        a.reconcile(&set(&["web-1"]));
        assert!(a.ip("web-0").is_none());
        a.reconcile(&set(&["web-1", "web-2"]));
        assert!(a.ip("web-2").unwrap().starts_with("100.64.5."));
    }

    #[test]
    fn no_subnet_no_assignment() {
        let mut a = SandboxIp::new();
        a.reconcile(&set(&["web-0"]));
        assert!(a.ip("web-0").is_none());
    }
}
