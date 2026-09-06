// SPDX-License-Identifier: MIT

//! Isolated sandbox networks (root-only fabric).
//!
//! Each compose `network` becomes a loopback /24; each service on it gets an IP
//! (a `lo0` alias) and runs under a dedicated uid. A `pf` ruleset then blocks
//! every service uid from the keg network block *except its own networks' /24s* —
//! so same-network sandboxes can talk and cross-network traffic is denied. This is
//! the enforcement behind compose `networks:`. Without root it's unavailable and
//! callers fall back to the flat default network (shared loopback + env discovery).
//!
//! macOS has no network namespace, so isolation is enforcement-based (pf keyed by
//! uid), not a separate stack: a sandbox can't *reach* another network, though it
//! still shares the host stack. Proven viable by experiment (see the investigation).

use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

/// All keg networks live in this loopback /16. pf blocks a service uid from the
/// whole block, then re-allows its own /24s (last-match-wins), so other networks
/// are denied while localhost (127.0.0.1) and real egress are untouched.
const NET_BLOCK: &str = "127.30.0.0/16";
const UID_BASE: u32 = 21000;

#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub project: String,
    /// network name -> third octet `k` (its /24 is 127.30.k.0/24).
    pub nets: BTreeMap<String, u8>,
    pub svcs: BTreeMap<String, Svc>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Svc {
    pub uid: u32,
    pub account: String,
    /// network name -> this service's IP on it.
    pub ips: BTreeMap<String, String>,
}

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn cidr(k: u8) -> String {
    format!("127.30.{k}.0/24")
}

/// Deterministically allocate network /24s + per-service IPs and uids from the
/// service→networks membership. Networks are based at a per-project octet offset
/// (so two projects rarely collide), services numbered by sorted name.
pub fn plan(project: &str, svc_nets: &BTreeMap<String, Vec<String>>) -> Plan {
    let mut names: Vec<String> = svc_nets.values().flatten().cloned().collect();
    names.sort();
    names.dedup();
    let base: u8 = (project.bytes().fold(0u32, |a, b| a.wrapping_add(b as u32)) % 200) as u8;
    let mut nets = BTreeMap::new();
    for (i, n) in names.iter().enumerate() {
        nets.insert(n.clone(), base.wrapping_add(i as u8));
    }
    let mut svcs = BTreeMap::new();
    for (si, (svc, mem)) in svc_nets.iter().enumerate() {
        let uid = UID_BASE + si as u32;
        let host = 2 + si as u32; // .2, .3, ... unique per service
        let ips = mem
            .iter()
            .map(|n| (n.clone(), format!("127.30.{}.{}", nets[n], host)))
            .collect();
        svcs.insert(
            svc.clone(),
            Svc {
                uid,
                account: format!("_keg{uid}"),
                ips,
            },
        );
    }
    Plan {
        project: project.into(),
        nets,
        svcs,
    }
}

/// The pf filter rules implementing cross-network isolation (one block + per-own-net
/// allow per service uid). Pure function of the plan — unit-tested.
pub fn pf_rules(plan: &Plan) -> String {
    let mut s = String::new();
    for svc in plan.svcs.values() {
        s.push_str(&format!(
            "block drop out from any to {NET_BLOCK} user {}\n",
            svc.uid
        ));
        for net in svc.ips.keys() {
            s.push_str(&format!(
                "pass out from any to {} user {}\n",
                cidr(plan.nets[net]),
                svc.uid
            ));
        }
    }
    s
}

/// IPs of peers that share at least one network with `svc`, as discovery env:
/// `<PEER>_HOST`/`<PEER>_PORT`-less — just `<PEER>_ADDR_NET` is overkill, so we
/// emit `<PEER>_HOST=<ip on the shared network>` (caller adds ports if exposed).
pub fn shared_peer_ips(plan: &Plan, svc: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(me) = plan.svcs.get(svc) else {
        return out;
    };
    let my_nets: Vec<&String> = me.ips.keys().collect();
    for (peer, pdef) in &plan.svcs {
        if peer == svc {
            continue;
        }
        // pick a network we share; use the peer's IP on it
        if let Some(net) = my_nets.iter().find(|n| pdef.ips.contains_key(**n)) {
            out.insert(peer.clone(), pdef.ips[*net].clone());
        }
    }
    out
}

// ---- root system operations ----

fn run(cmd: &str, args: &[&str]) -> Result<()> {
    let st = Command::new(cmd)
        .args(args)
        .status()
        .with_context(|| format!("running {cmd}"))?;
    if !st.success() {
        bail!("{cmd} {args:?} failed");
    }
    Ok(())
}

fn create_account(account: &str, uid: u32) -> Result<()> {
    let u = uid.to_string();
    let path = format!("/Users/{account}");
    // Idempotent: delete any stale account first (quietly — it usually won't exist).
    let _ = Command::new("dscl")
        .args([".", "-delete", &path])
        .stderr(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .status();
    run("dscl", &[".", "-create", &path])?;
    run("dscl", &[".", "-create", &path, "UniqueID", &u])?;
    run("dscl", &[".", "-create", &path, "PrimaryGroupID", "20"])?;
    run(
        "dscl",
        &[".", "-create", &path, "UserShell", "/usr/bin/false"],
    )?;
    run(
        "dscl",
        &[".", "-create", &path, "NFSHomeDirectory", "/var/empty"],
    )?;
    Ok(())
}

fn state_dir() -> PathBuf {
    crate::store::root()
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("/var/root/.keg"))
        .join("networks")
}

fn pf_enabled() -> bool {
    Command::new("pfctl")
        .args(["-s", "info"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("Status: Enabled"))
        .unwrap_or(false)
}

/// Bring the fabric up: accounts + loopback aliases + pf isolation rules.
pub fn up(plan: &Plan) -> Result<()> {
    if !is_root() {
        bail!("isolated networks need root — run under sudo (or omit `networks:`)");
    }
    for svc in plan.svcs.values() {
        create_account(&svc.account, svc.uid)?;
        for ip in svc.ips.values() {
            run("ifconfig", &["lo0", "alias", ip, "up"])?;
        }
    }
    // Record whether pf was already on, so `down` can restore the prior state.
    let was = pf_enabled();
    std::fs::create_dir_all(state_dir())?;
    std::fs::write(
        state_dir().join(format!("{}.state", plan.project)),
        if was { "1" } else { "0" },
    )?;
    // Load /etc/pf.conf (Apple anchors) + our isolation rules as the ruleset.
    let base = std::fs::read_to_string("/etc/pf.conf").unwrap_or_default();
    let combined = format!("{base}\n# keg isolated networks\n{}", pf_rules(plan));
    let f = state_dir().join(format!("{}.pf", plan.project));
    std::fs::write(&f, combined)?;
    run("pfctl", &["-f", &f.to_string_lossy()])?;
    if !was {
        let _ = run("pfctl", &["-e"]);
    }
    Ok(())
}

/// Tear the fabric down: restore pf, remove aliases + accounts.
pub fn down(plan: &Plan) -> Result<()> {
    if !is_root() {
        bail!("isolated networks need root — run under sudo");
    }
    let was = std::fs::read_to_string(state_dir().join(format!("{}.state", plan.project)))
        .map(|s| s.trim() == "1")
        .unwrap_or(false);
    let _ = run("pfctl", &["-f", "/etc/pf.conf"]);
    if !was {
        let _ = run("pfctl", &["-d"]);
    }
    for svc in plan.svcs.values() {
        for ip in svc.ips.values() {
            let _ = run("ifconfig", &["lo0", "-alias", ip]);
        }
        let _ = run(
            "dscl",
            &[".", "-delete", &format!("/Users/{}", svc.account)],
        );
    }
    let _ = std::fs::remove_file(state_dir().join(format!("{}.state", plan.project)));
    let _ = std::fs::remove_file(state_dir().join(format!("{}.pf", plan.project)));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn membership() -> BTreeMap<String, Vec<String>> {
        // web->[frontend], api->[frontend,backend], db->[backend]
        let mut m = BTreeMap::new();
        m.insert("web".into(), vec!["frontend".into()]);
        m.insert("api".into(), vec!["frontend".into(), "backend".into()]);
        m.insert("db".into(), vec!["backend".into()]);
        m
    }

    #[test]
    fn plan_allocates_distinct_ips_and_uids() {
        let p = plan("proj", &membership());
        // 2 networks, 3 services
        assert_eq!(p.nets.len(), 2);
        assert_eq!(p.svcs.len(), 3);
        // api is multi-homed (one IP per network), web/db single-homed
        assert_eq!(p.svcs["api"].ips.len(), 2);
        assert_eq!(p.svcs["web"].ips.len(), 1);
        // all IPs distinct
        let mut ips: Vec<&String> = p.svcs.values().flat_map(|s| s.ips.values()).collect();
        ips.sort();
        let n = ips.len();
        ips.dedup();
        assert_eq!(ips.len(), n, "service IPs must be unique");
        // uids distinct
        let mut uids: Vec<u32> = p.svcs.values().map(|s| s.uid).collect();
        uids.sort();
        uids.dedup();
        assert_eq!(uids.len(), 3);
    }

    #[test]
    fn pf_rules_isolate_cross_network() {
        let p = plan("proj", &membership());
        let rules = pf_rules(&p);
        // each service: one block of the whole keg block + an allow per own net
        for s in p.svcs.values() {
            assert!(rules.contains(&format!(
                "block drop out from any to {NET_BLOCK} user {}",
                s.uid
            )));
            assert_eq!(
                rules.matches(&format!("user {}", s.uid)).count(),
                1 + s.ips.len(),
                "one block + one allow per own network"
            );
        }
    }

    #[test]
    fn discovery_is_scoped_to_shared_networks() {
        let p = plan("proj", &membership());
        // web shares 'frontend' with api, but NOTHING with db
        let peers = shared_peer_ips(&p, "web");
        assert!(peers.contains_key("api"));
        assert!(!peers.contains_key("db"), "web and db share no network");
        // api shares with both
        let ap = shared_peer_ips(&p, "api");
        assert!(ap.contains_key("web") && ap.contains_key("db"));
    }
}
