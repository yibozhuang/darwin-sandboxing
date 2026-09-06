// SPDX-License-Identifier: MIT

//! Migration fidelity: compare a source cluster's snapshot against the target's, object
//! by object and field by field.
//!
//! The drill used to assert per-kind object **counts**. A count cannot see a spec that
//! came back mutated, a status field that was dropped, or a label that vanished — and it
//! is satisfied by any object of the right kind, so one object silently replacing another
//! reads as a pass. This compares the objects themselves.
//!
//! What is deliberately **not** compared is listed in [`is_reconciled`] and in
//! [`compare`]'s own docs, each with the reason it is there. That list is the honest
//! statement of what the drill does not check; anything outside it must match exactly.

use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};

/// `(kind, namespace, name)` — an object's identity across clusters. Deliberately not the
/// uid, which a restore regenerates.
pub type Key = (String, String, String);

#[derive(Debug)]
pub enum Detail {
    /// Present in the source, absent from the target — the failure a migration exists to
    /// prevent.
    Missing,
    /// Present in both, but a field that should have survived did not match.
    Changed {
        path: String,
        from: String,
        to: String,
    },
}

#[derive(Debug)]
pub struct Finding {
    pub key: Key,
    pub detail: Detail,
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (kind, ns, name) = &self.key;
        match &self.detail {
            Detail::Missing => write!(f, "{kind} {ns}/{name}: MISSING from the target"),
            Detail::Changed { path, from, to } => {
                write!(f, "{kind} {ns}/{name}: {path} changed {from} -> {to}")
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct Report {
    /// Objects that matched on every compared field.
    pub matched: usize,
    /// Objects the target holds that the source did not — its own nodes, its own default
    /// namespace, Services its controllers derived. Expected, and reported for visibility
    /// rather than asserted on.
    pub extra: Vec<Key>,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.findings.is_empty()
    }
}

/// Status a controller owns and will rewrite in the target cluster, so a difference is
/// convergence rather than loss.
///
/// Everything not listed is compared — notably `Network.status.cidr`, which is where a
/// Network's allocated subnet lives, and `Volume.status.phase`.
fn is_reconciled(kind: &str, field: &str) -> bool {
    match kind {
        // The scheduler is the single writer of App status, and placement necessarily
        // names the target's own nodes — the source's node names mean nothing there.
        "App" => true,
        // Liveness is in-memory and per-cluster: readiness, heartbeat and sandbox counts
        // are re-derived from the target's own agents.
        "Node" => true,
        // The holder controller re-derives which nodes carry a wrap.
        "Secret" => field == "holders",
        // Everything below is derived from placement, so it follows the replicas onto the
        // target's nodes. The lifecycle fields next to them (a Volume's phase) are not
        // derived and stay compared — losing `Released` would silently change whether
        // data is reclaimed.
        "Volume" => field == "attachments",
        "Service" => field == "endpoints",
        _ => false,
    }
}

fn key_of(o: &serde_json::Value) -> Key {
    (
        o["kind"].as_str().unwrap_or_default().to_string(),
        o["metadata"]["namespace"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        o["metadata"]["name"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
    )
}

fn objects(snapshot: &[u8]) -> Result<BTreeMap<Key, serde_json::Value>> {
    let v: serde_json::Value = serde_json::from_slice(snapshot)?;
    Ok(v["objects"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|o| (key_of(&o), o))
        .collect())
}

/// Render a value for a finding, truncated so one large spec can't bury the report.
fn brief(v: &serde_json::Value) -> String {
    let s = if v.is_null() {
        "(absent)".to_string()
    } else {
        v.to_string()
    };
    if s.chars().count() > 120 {
        format!("{}…", s.chars().take(119).collect::<String>())
    } else {
        s
    }
}

/// Walk two values together, recording every differing leaf path.
fn diff_into(
    path: &str,
    a: &serde_json::Value,
    b: &serde_json::Value,
    out: &mut Vec<(String, String, String)>,
) {
    if a == b {
        return;
    }
    match (a, b) {
        (serde_json::Value::Object(ma), serde_json::Value::Object(mb)) => {
            let keys: BTreeSet<&String> = ma.keys().chain(mb.keys()).collect();
            for k in keys {
                let null = serde_json::Value::Null;
                diff_into(
                    &format!("{path}.{k}"),
                    ma.get(k).unwrap_or(&null),
                    mb.get(k).unwrap_or(&null),
                    out,
                );
            }
        }
        _ => out.push((path.to_string(), brief(a), brief(b))),
    }
}

/// Compare a source snapshot against a target snapshot.
///
/// `skipped_kinds` are kinds the migration intentionally did not carry (Node and Volume
/// in migration mode — they describe machines and disks that did not come along), so
/// their absence in the target is expected rather than a finding.
///
/// `metadata.uid`, `resourceVersion` and `creationTimestamp` are not compared: the store
/// stamps all three when a `Create` is applied (`raft/sm.rs`), so a restored object cannot
/// carry the source's. That is a real fidelity loss — an object migrates as a copy, not as
/// itself — but nothing in fleet references a uid, so nothing depends on it. It is left
/// uncompared because it *cannot* match, not because it does not matter.
pub fn compare(source: &[u8], target: &[u8], skipped_kinds: &[&str]) -> Result<Report> {
    let src = objects(source)?;
    let dst = objects(target)?;
    let mut report = Report::default();

    for (key, s) in &src {
        let (kind, _, _) = key;
        if skipped_kinds.contains(&kind.as_str()) {
            continue;
        }
        let Some(t) = dst.get(key) else {
            report.findings.push(Finding {
                key: key.clone(),
                detail: Detail::Missing,
            });
            continue;
        };

        let mut diffs = Vec::new();
        // spec: the authoritative, operator-authored content. Never reconciled, so any
        // difference is loss.
        diff_into("spec", &s["spec"], &t["spec"], &mut diffs);
        // labels + annotations: selectors and operator intent ride on these.
        for f in ["labels", "annotations"] {
            diff_into(
                &format!("metadata.{f}"),
                &s["metadata"][f],
                &t["metadata"][f],
                &mut diffs,
            );
        }
        // status: compared unless a controller owns it in the target.
        let mut status_diffs = Vec::new();
        diff_into("status", &s["status"], &t["status"], &mut status_diffs);
        diffs.extend(status_diffs.into_iter().filter(|(path, _, _)| {
            let field = path.strip_prefix("status.").unwrap_or("");
            let head = field.split('.').next().unwrap_or("");
            !is_reconciled(kind, head)
        }));

        if diffs.is_empty() {
            report.matched += 1;
        }
        for (path, from, to) in diffs {
            report.findings.push(Finding {
                key: key.clone(),
                detail: Detail::Changed { path, from, to },
            });
        }
    }

    for key in dst.keys() {
        if !src.contains_key(key) {
            report.extra.push(key.clone());
        }
    }
    Ok(report)
}

/// Assert the two kinds a snapshot must never carry are absent from it.
///
/// `Event` is audit churn and `JoinTicket` is a live single-use credential — restoring one
/// would resurrect a ticket that was already redeemed, letting whoever still holds its
/// value obtain a certificate for that node name.
pub fn excluded_kinds_absent(snapshot: &[u8]) -> Result<()> {
    let found: BTreeSet<String> = objects(snapshot)?
        .keys()
        .map(|(kind, _, _)| kind.clone())
        .filter(|k| k == "Event" || k == "JoinTicket")
        .collect();
    anyhow::ensure!(
        found.is_empty(),
        "the snapshot carries kinds that must never be exported: {found:?}"
    );
    Ok(())
}

/// Print a report, listing findings most-informative first (missing objects before
/// field changes) and capping the tail so a systematic failure stays readable.
pub fn print(report: &Report) {
    println!(
        "  fidelity: {} objects matched, {} extra in target, {} finding(s)",
        report.matched,
        report.extra.len(),
        report.findings.len()
    );
    let (missing, changed): (Vec<_>, Vec<_>) = report
        .findings
        .iter()
        .partition(|f| matches!(f.detail, Detail::Missing));
    for f in missing.iter().chain(changed.iter()).take(25) {
        println!("    \x1b[31m{f}\x1b[0m");
    }
    if report.findings.len() > 25 {
        println!("    … and {} more", report.findings.len() - 25);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(objects: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "version": 1, "resource_version": 1, "objects": objects
        }))
        .unwrap()
    }

    fn app(name: &str, image: &str) -> serde_json::Value {
        serde_json::json!({
            "kind": "App",
            "metadata": { "name": name, "namespace": "migration" },
            "spec": { "image": image, "replicas": 2 },
            "status": {}
        })
    }

    #[test]
    fn an_identical_cluster_has_no_findings() {
        let a = snap(serde_json::json!([app("web", "mock:1")]));
        let r = compare(&a, &a, &[]).unwrap();
        assert!(r.ok(), "{:?}", r.findings);
        assert_eq!(r.matched, 1);
    }

    /// The failure the whole drill exists to catch: an object that simply did not arrive.
    #[test]
    fn a_dropped_object_is_reported_missing() {
        let src = snap(serde_json::json!([
            app("web", "mock:1"),
            app("api", "mock:1")
        ]));
        let dst = snap(serde_json::json!([app("web", "mock:1")]));
        let r = compare(&src, &dst, &[]).unwrap();
        assert_eq!(r.findings.len(), 1);
        assert!(matches!(r.findings[0].detail, Detail::Missing));
        assert_eq!(r.findings[0].key.2, "api");
    }

    /// What a per-kind count is blind to: the right number of objects, wrong contents.
    #[test]
    fn a_mutated_spec_is_caught_even_though_the_count_matches() {
        let src = snap(serde_json::json!([app("web", "mock:1")]));
        let dst = snap(serde_json::json!([app("web", "mock:2")]));
        let r = compare(&src, &dst, &[]).unwrap();
        assert_eq!(r.matched, 0);
        assert_eq!(r.findings.len(), 1);
        match &r.findings[0].detail {
            Detail::Changed { path, .. } => assert_eq!(path, "spec.image"),
            d => panic!("expected a spec change, got {d:?}"),
        }
    }

    /// A Network's allocated subnet lives in status, so status cannot be exempted
    /// wholesale — only per-kind, for controllers that genuinely re-derive it.
    #[test]
    fn a_lost_network_cidr_is_caught() {
        let net = |cidr: serde_json::Value| {
            serde_json::json!({
                "kind": "Network",
                "metadata": { "name": "corpus-net", "namespace": "migration" },
                "spec": {},
                "status": { "cidr": cidr }
            })
        };
        let src = snap(serde_json::json!([net("127.30.199.0/24".into())]));
        let dst = snap(serde_json::json!([net(serde_json::Value::Null)]));
        let r = compare(&src, &dst, &[]).unwrap();
        assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
        match &r.findings[0].detail {
            Detail::Changed { path, to, .. } => {
                assert_eq!(path, "status.cidr");
                assert_eq!(to, "(absent)");
            }
            d => panic!("expected a status change, got {d:?}"),
        }
    }

    /// An App's placement names the source cluster's nodes; the target's scheduler
    /// re-places onto its own. That is convergence, not loss.
    #[test]
    fn a_replaced_app_placement_is_not_a_finding() {
        let placed = |node: &str| {
            serde_json::json!({
                "kind": "App",
                "metadata": { "name": "web", "namespace": "migration" },
                "spec": { "image": "mock:1", "replicas": 1 },
                "status": { "placement": { "web-0": node } }
            })
        };
        let src = snap(serde_json::json!([placed("old-node-1")]));
        let dst = snap(serde_json::json!([placed("new-node-7")]));
        let r = compare(&src, &dst, &[]).unwrap();
        assert!(r.ok(), "{:?}", r.findings);
    }

    /// The target has its own nodes and its own controller-derived objects. Those are
    /// expected, and must not read as a migration failure.
    #[test]
    fn objects_only_in_the_target_are_extra_not_findings() {
        let src = snap(serde_json::json!([app("web", "mock:1")]));
        let dst = snap(serde_json::json!([
            app("web", "mock:1"),
            { "kind": "Node", "metadata": { "name": "new-node-1", "namespace": "" },
              "spec": {}, "status": {} }
        ]));
        let r = compare(&src, &dst, &[]).unwrap();
        assert!(r.ok(), "{:?}", r.findings);
        assert_eq!(r.extra.len(), 1);
    }

    /// Migration mode does not carry Nodes, so the source's must not be reported missing.
    #[test]
    fn skipped_kinds_are_not_reported_missing() {
        let node = serde_json::json!({
            "kind": "Node", "metadata": { "name": "old-node-1", "namespace": "" },
            "spec": {}, "status": {}
        });
        let src = snap(serde_json::json!([app("web", "mock:1"), node]));
        let dst = snap(serde_json::json!([app("web", "mock:1")]));
        assert!(compare(&src, &dst, &["Node"]).unwrap().ok());
        // …but without the exemption it is a finding, or the exemption proves nothing.
        assert_eq!(compare(&src, &dst, &[]).unwrap().findings.len(), 1);
    }

    #[test]
    fn excluded_kinds_are_rejected_if_a_snapshot_carries_them() {
        let clean = snap(serde_json::json!([app("web", "mock:1")]));
        assert!(excluded_kinds_absent(&clean).is_ok());
        let dirty = snap(serde_json::json!([
            { "kind": "JoinTicket", "metadata": { "name": "t1", "namespace": "" },
              "spec": {}, "status": {} }
        ]));
        assert!(excluded_kinds_absent(&dirty).is_err());
    }
}
