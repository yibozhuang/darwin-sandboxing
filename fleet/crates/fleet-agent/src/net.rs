// SPDX-License-Identifier: MIT

//! Node-side network isolation — the enforcement half of fleet networking.
//!
//! For each local sandbox on a Network, this allocates a stable dedicated uid + a
//! private IP in the network's CP-assigned /24, and programs `pf` so the sandbox's
//! uid can reach only its own networks (default-deny the rest of the keg block).
//! This is exactly the mechanism proven in the network-isolation investigation
//! (dedicated uid + pf per-uid rules + lo0 aliases), driven dynamically as the
//! scheduler moves sandboxes on and off this node.
//!
//! Allocation + rule generation are pure and unit-tested; `apply`/`teardown` run
//! `dscl`/`ifconfig`/`pfctl` and need root (a no-op otherwise, so unprivileged dev
//! still runs — just without enforced isolation).

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

const UID_BASE: u32 = 21000;
/// All fleet networks live in this loopback block; pf denies a uid the whole block
/// except its own /24s.
const NET_BLOCK: &str = "127.30.0.0/16";

/// A network this sandbox joins + the /24 the control plane allocated for it.
#[derive(Debug, Clone, PartialEq)]
pub struct NetRef {
    pub network: String,
    pub cidr: String, // "127.30.k.0/24"
}

/// A sandbox's node-local network identity.
#[derive(Debug, Clone, PartialEq)]
pub struct Assignment {
    pub uid: u32,
    pub account: String,
    pub ips: BTreeMap<String, String>, // network -> "127.30.k.h"
}

/// Stateful, node-local network allocator + pf programmer. Owned by the agent's run
/// loop across reconciles so uid/IP assignments are stable for a sandbox's lifetime.
#[derive(Default)]
pub struct NetManager {
    assignments: BTreeMap<String, Assignment>, // sandbox name -> assignment
    used_uids: BTreeSet<u32>,
    used_hosts: BTreeMap<String, BTreeSet<u8>>, // network -> used host octets
    applied_accounts: BTreeSet<String>,         // OS accounts created last apply
    applied_ips: BTreeSet<String>,              // lo0 aliases created last apply
    pf_hooked: bool,
    pf_was_enabled: bool,
}

fn cidr_prefix(cidr: &str) -> String {
    // "127.30.k.0/24" -> "127.30.k"
    cidr.rsplit_once('.')
        .map(|(p, _)| p.to_string())
        .unwrap_or_else(|| cidr.to_string())
}

fn net24_of(ip: &str) -> String {
    // "127.30.k.h" -> "127.30.k.0/24"
    format!("{}.0/24", cidr_prefix(ip))
}

impl NetManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reconcile assignments to the desired local sandbox→networks set: free ones
    /// that are gone, allocate a stable uid + per-network IP for new ones. Pure.
    pub fn reconcile_alloc(&mut self, desired: &BTreeMap<String, Vec<NetRef>>) {
        // Free assignments for sandboxes that are no longer desired.
        let gone: Vec<String> = self
            .assignments
            .keys()
            .filter(|s| !desired.contains_key(*s))
            .cloned()
            .collect();
        for s in gone {
            if let Some(a) = self.assignments.remove(&s) {
                self.used_uids.remove(&a.uid);
                for (net, ip) in &a.ips {
                    if let Some(hosts) = self.used_hosts.get_mut(net) {
                        if let Some(h) = host_octet(ip) {
                            hosts.remove(&h);
                        }
                    }
                }
            }
        }
        // Allocate for new sandboxes.
        for (sandbox, nets) in desired {
            if self.assignments.contains_key(sandbox) {
                continue;
            }
            let uid = (UID_BASE..UID_BASE + 100_000)
                .find(|u| !self.used_uids.contains(u))
                .unwrap_or(UID_BASE);
            self.used_uids.insert(uid);
            let mut ips = BTreeMap::new();
            for nref in nets {
                let hosts = self.used_hosts.entry(nref.network.clone()).or_default();
                let host = (2u8..=254).find(|h| !hosts.contains(h)).unwrap_or(2);
                hosts.insert(host);
                ips.insert(
                    nref.network.clone(),
                    format!("{}.{host}", cidr_prefix(&nref.cidr)),
                );
            }
            self.assignments.insert(
                sandbox.clone(),
                Assignment {
                    uid,
                    account: format!("_fleet{uid}"),
                    ips,
                },
            );
        }
    }

    pub fn assignment(&self, sandbox: &str) -> Option<&Assignment> {
        self.assignments.get(sandbox)
    }

    /// pf rules enforcing per-uid network isolation. Pure — unit-tested.
    pub fn pf_rules(&self) -> String {
        let mut s = String::new();
        for a in self.assignments.values() {
            s.push_str(&format!(
                "block drop out from any to {NET_BLOCK} user {}\n",
                a.uid
            ));
            for ip in a.ips.values() {
                s.push_str(&format!(
                    "pass out from any to {} user {}\n",
                    net24_of(ip),
                    a.uid
                ));
            }
        }
        s
    }

    /// Program the node: dedicated accounts + lo0 aliases + the pf ruleset. Root; a
    /// no-op (isolation disabled) when unprivileged. Best-effort.
    pub fn apply(&mut self) -> anyhow::Result<()> {
        if !keg::network::is_root() {
            return Ok(());
        }
        // Current desired accounts + aliases.
        let cur_accounts: BTreeSet<String> = self
            .assignments
            .values()
            .map(|a| a.account.clone())
            .collect();
        let cur_ips: BTreeSet<String> = self
            .assignments
            .values()
            .flat_map(|a| a.ips.values().cloned())
            .collect();
        // GC accounts/aliases for sandboxes that are gone.
        for acct in self.applied_accounts.difference(&cur_accounts) {
            let _ = run("dscl", &[".", "-delete", &format!("/Users/{acct}")]);
        }
        for ip in self.applied_ips.difference(&cur_ips) {
            let _ = run("ifconfig", &["lo0", "-alias", ip]);
        }
        for a in self.assignments.values() {
            ensure_account(&a.account, a.uid);
            for ip in a.ips.values() {
                let _ = run("ifconfig", &["lo0", "alias", ip, "up"]);
            }
        }
        self.applied_accounts = cur_accounts;
        self.applied_ips = cur_ips;
        if !self.pf_hooked {
            self.pf_was_enabled = pf_enabled();
            self.pf_hooked = true;
            if !self.pf_was_enabled {
                let _ = run("pfctl", &["-e"]);
            }
        }
        // Load /etc/pf.conf (Apple anchors) + our per-uid isolation rules as the
        // ruleset. Reloading fully each time is safe (no stale rules).
        let base = std::fs::read_to_string("/etc/pf.conf").unwrap_or_default();
        let combined = format!("{base}\n# fleet network isolation\n{}", self.pf_rules());
        // Piped to `pfctl -f -` on stdin, never staged on disk. This runs as root, so a
        // fixed path under a world-writable dir (`/tmp/fleet-agent.pf`) was a
        // symlink/TOCTOU foothold twice over: a local user could pre-plant the path as a
        // symlink and have root's write clobber an arbitrary file, or swap the contents
        // between the write and pfctl reading them and have root load their firewall rules.
        // Same reasoning — and the same helper — as the NetworkPolicy path in `netpolicy`.
        let _ = crate::netpolicy::load_ruleset(&combined);
        Ok(())
    }

    /// Restore pf + remove accounts/aliases (best-effort). Call on agent shutdown.
    pub fn teardown(&mut self) {
        if !keg::network::is_root() {
            return;
        }
        let _ = run("pfctl", &["-f", "/etc/pf.conf"]);
        if self.pf_hooked && !self.pf_was_enabled {
            let _ = run("pfctl", &["-d"]);
        }
        for a in self.assignments.values() {
            for ip in a.ips.values() {
                let _ = run("ifconfig", &["lo0", "-alias", ip]);
            }
            let _ = run("dscl", &[".", "-delete", &format!("/Users/{}", a.account)]);
        }
    }
}

fn host_octet(ip: &str) -> Option<u8> {
    ip.rsplit('.').next()?.parse().ok()
}

/// This node's primary IPv4: the local address it uses to reach `reference` ("host:port").
///
/// Connecting a UDP socket sends no packets — it only fixes the default destination — so this is a
/// cheap, side-effect-free way to ask the kernel which interface (and current-lease IP) faces the
/// cluster, correct even on a multi-homed host. Returns `None` if `reference` can't be resolved or
/// the picked address is loopback/unspecified.
///
/// This is what lets a node **self-heal after its DHCP lease changes** (e.g. across a reboot):
/// re-detected at startup, so the overlay endpoint and resolver always reflect the current IP
/// instead of a value baked into a launchd plist.
pub fn detect_primary_ipv4(reference: &str) -> Option<String> {
    use std::net::{IpAddr, ToSocketAddrs, UdpSocket};
    let dest = reference.to_socket_addrs().ok()?.find(|a| a.is_ipv4())?;
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect(dest).ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip.to_string()),
        _ => None,
    }
}

/// Resolve `host` (an IP or a hostname) to a concrete IPv4 string. An IP passes through; a name is
/// resolved via the system resolver (incl. mDNS `.local`). `None` if it doesn't resolve to IPv4.
pub fn resolve_ipv4(host: &str) -> Option<String> {
    use std::net::ToSocketAddrs;
    // ToSocketAddrs needs a port; any works, we only read the IP back.
    format!("{host}:0")
        .to_socket_addrs()
        .ok()?
        .find(|a| a.is_ipv4())
        .map(|a| a.ip().to_string())
}

/// Install a macOS scoped resolver so `*.fleet` lookups (from the host and its
/// shared-network sandboxes) go to the cluster DNS at `dns_addr` ("host:port"). Root;
/// a no-op otherwise.
///
/// `host` may be a hostname, not just an IP: the resolver file itself requires an IP, so a name is
/// resolved here at install time. Passing the DNS node's hostname (rather than its IP) is what
/// keeps this pointing at the right node across a DHCP change — the agent re-resolves it on each
/// start.
pub fn install_resolver(dns_addr: &str) {
    if !keg::network::is_root() {
        tracing::warn!(
            "not root; skipping /etc/resolver/fleet (sandboxes won't auto-resolve *.fleet)"
        );
        return;
    }
    let Some((host, port)) = dns_addr.rsplit_once(':') else {
        return;
    };
    let Some(ip) = resolve_ipv4(host) else {
        tracing::warn!(
            dns = dns_addr,
            "cluster DNS host did not resolve; skipping resolver"
        );
        return;
    };
    let _ = std::fs::create_dir_all("/etc/resolver");
    if std::fs::write(
        "/etc/resolver/fleet",
        format!("nameserver {ip}\nport {port}\n"),
    )
    .is_ok()
    {
        tracing::info!(
            dns = dns_addr,
            resolved = %ip,
            "installed /etc/resolver/fleet (*.fleet -> cluster DNS)"
        );
    }
}

/// Remove the scoped resolver (call on agent shutdown). Root.
pub fn remove_resolver() {
    if keg::network::is_root() {
        let _ = std::fs::remove_file("/etc/resolver/fleet");
    }
}

fn run(cmd: &str, args: &[&str]) -> std::io::Result<std::process::ExitStatus> {
    Command::new(cmd)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
}

fn pf_enabled() -> bool {
    Command::new("pfctl")
        .args(["-s", "info"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("Status: Enabled"))
        .unwrap_or(false)
}

fn ensure_account(account: &str, uid: u32) {
    let path = format!("/Users/{account}");
    let u = uid.to_string();
    let _ = run("dscl", &[".", "-delete", &path]); // stale
    let _ = run("dscl", &[".", "-create", &path]);
    let _ = run("dscl", &[".", "-create", &path, "UniqueID", &u]);
    let _ = run("dscl", &[".", "-create", &path, "PrimaryGroupID", "20"]);
    let _ = run(
        "dscl",
        &[".", "-create", &path, "UserShell", "/usr/bin/false"],
    );
    let _ = run(
        "dscl",
        &[".", "-create", &path, "NFSHomeDirectory", "/var/empty"],
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_and_octet_helpers() {
        assert_eq!(cidr_prefix("127.30.5.0/24"), "127.30.5");
        assert_eq!(net24_of("127.30.5.42"), "127.30.5.0/24");
        assert_eq!(host_octet("127.30.5.42"), Some(42));
        assert_eq!(host_octet("garbage"), None);
    }

    #[test]
    fn resolve_ipv4_passes_through_a_literal_and_rejects_garbage() {
        assert_eq!(resolve_ipv4("192.168.1.9").as_deref(), Some("192.168.1.9"));
        assert_eq!(resolve_ipv4("127.0.0.1").as_deref(), Some("127.0.0.1"));
        assert_eq!(resolve_ipv4("definitely not a host"), None);
    }

    #[test]
    fn detect_primary_ipv4_finds_a_non_loopback_address() {
        // Reference a routable address (no packets are sent — UDP connect only fixes the dest).
        // On any machine with a real interface this returns that interface's current IP; skip
        // gracefully in a network-less sandbox rather than asserting an environment.
        if let Some(ip) = detect_primary_ipv4("192.0.2.1:9") {
            let parsed: std::net::Ipv4Addr = ip.parse().expect("returns a valid IPv4");
            assert!(!parsed.is_loopback() && !parsed.is_unspecified());
        }
    }

    fn nref(name: &str, k: u8) -> NetRef {
        NetRef {
            network: name.into(),
            cidr: format!("127.30.{k}.0/24"),
        }
    }

    #[test]
    fn allocates_stable_uids_and_ips_and_frees() {
        let mut m = NetManager::new();
        let mut desired = BTreeMap::new();
        desired.insert("web-0".to_string(), vec![nref("frontend", 1)]);
        desired.insert(
            "api-0".to_string(),
            vec![nref("frontend", 1), nref("backend", 2)],
        );
        m.reconcile_alloc(&desired);

        let web = m.assignment("web-0").unwrap().clone();
        let api = m.assignment("api-0").unwrap().clone();
        assert_ne!(web.uid, api.uid, "distinct uids");
        assert!(web.ips["frontend"].starts_with("127.30.1."));
        assert_eq!(api.ips.len(), 2, "api is on two networks");
        assert_ne!(
            web.ips["frontend"], api.ips["frontend"],
            "distinct IPs on the shared network"
        );

        // stable across reconciles
        m.reconcile_alloc(&desired);
        assert_eq!(m.assignment("web-0").unwrap().uid, web.uid, "uid is stable");

        // free web-0
        desired.remove("web-0");
        m.reconcile_alloc(&desired);
        assert!(m.assignment("web-0").is_none());
        // its uid + host are now reusable
        assert!(!m.used_uids.contains(&web.uid));
    }

    #[test]
    fn pf_rules_isolate_per_uid() {
        let mut m = NetManager::new();
        let mut desired = BTreeMap::new();
        desired.insert("web-0".to_string(), vec![nref("frontend", 1)]);
        m.reconcile_alloc(&desired);
        let uid = m.assignment("web-0").unwrap().uid;
        let rules = m.pf_rules();
        assert!(rules.contains(&format!(
            "block drop out from any to 127.30.0.0/16 user {uid}"
        )));
        assert!(rules.contains(&format!("pass out from any to 127.30.1.0/24 user {uid}")));
        // no allowance for other networks
        assert!(!rules.contains("127.30.2.0/24"));
    }
}
