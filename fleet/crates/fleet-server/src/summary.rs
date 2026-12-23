// SPDX-License-Identifier: MIT

//! `GET /api/v1/summary` — one bounded cluster rollup.
//!
//! Exists because of the scale model. A dashboard's landing page wants "how many
//! nodes, how many are ready, how much of the cluster is committed, what's unhealthy"
//! — and the only way to answer that from the generic list endpoints is to download
//! every Node and every App. At 5000 nodes that is tens of megabytes per refresh, to
//! render about twenty numbers.
//!
//! So the rollup is computed here and the response is **bounded**: fixed-size counters
//! plus top-N lists capped at [`TOP_N`], whatever the cluster's size. The computation
//! is still a store scan (as `/metrics` already is) — what this saves is the
//! serialization and the wire, which is what actually hurts a browser.
//!
//! Deliberately *not* a replacement for `/metrics`: that one is open, Prometheus-text,
//! and cluster-gauges-only. This one is authenticated, JSON, and carries the named
//! detail (which Apps are degraded, which warnings fired) a human needs to act.

use fleet_api::kinds::{Allocation, AppSpec, AppStatus};
use fleet_api::{Object, Store};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// How many entries a top-N list may carry. The point of this endpoint is a response
/// whose size doesn't track the cluster's, so every list here is capped.
pub const TOP_N: usize = 20;

/// The whole rollup.
///
/// Field names are snake_case on the wire, matching `Metadata` and `List` — the two
/// envelope types every client already parses. (App *status* uses camelCase
/// `readyReplicas`; that is preexisting on the wire and not something a new endpoint
/// should spread.)
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, schemars::JsonSchema)]
pub struct Summary {
    pub nodes: NodeCounts,
    pub apps: AppCounts,
    pub replicas: ReplicaCounts,
    /// Sandboxes running cluster-wide, from live heartbeats (never the store).
    pub sandboxes: u64,
    /// Advertised capacity of the ready nodes.
    pub capacity: Allocation,
    /// What the scheduler has committed of that capacity.
    pub allocated: Allocation,
    /// What the nodes MEASURE their sandboxes to be using, right now.
    ///
    /// Distinct from `allocated`, which is what Apps *reserved*: a cluster where no App
    /// declares `resources` commits nothing no matter how busy it is, and this is the
    /// number that says so. `None` when no node reports usage — an older agent fleet —
    /// which must not read as an idle cluster.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<Usage>,
    /// Object count per kind plural — what a nav sidebar needs without listing anything.
    pub counts: BTreeMap<String, usize>,
    /// Apps with fewer ready replicas than desired, worst first. Capped at [`TOP_N`].
    pub degraded_apps: Vec<DegradedApp>,
    /// The most recent Warning events, newest first. Capped at [`TOP_N`].
    pub warnings: Vec<Warning>,
    /// The most heavily committed nodes, fullest first. Capped at [`TOP_N`].
    ///
    /// Here so a dashboard can show the *shape* of the cluster — which machines are
    /// carrying it — without listing five thousand nodes to draw a strip of bars. The
    /// same reasoning as `degraded_apps`: a bounded, ranked slice answers the question,
    /// and the totals above it stay authoritative.
    pub busiest_nodes: Vec<NodeLoad>,
    /// The revision this rollup was taken at, so a client can watch on from here.
    pub resource_version: u64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, schemars::JsonSchema)]
pub struct NodeCounts {
    pub total: usize,
    pub ready: usize,
    pub not_ready: usize,
    /// Cordoned or draining: still running work, but taking none.
    pub unschedulable: usize,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, schemars::JsonSchema)]
pub struct AppCounts {
    pub total: usize,
    /// Every desired replica ready.
    pub healthy: usize,
    /// At least one desired replica not ready.
    pub degraded: usize,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, schemars::JsonSchema)]
pub struct ReplicaCounts {
    pub desired: u64,
    /// Placed on a node by the scheduler.
    pub scheduled: u64,
    /// Actually running and passing their health check, per the agents.
    pub ready: u64,
    /// Desired but unplaced — nothing fit, or nothing matched the selector. The
    /// single most useful "something is wrong" number in the cluster.
    pub pending: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, schemars::JsonSchema)]
pub struct DegradedApp {
    pub namespace: String,
    pub name: String,
    pub desired: u32,
    pub scheduled: u32,
    pub ready: u32,
}

/// Cluster-wide measured consumption.
///
/// Distinct from [`crate::liveness::NodeUsage`] by its last field, and deliberately so:
/// a node counts the *sandboxes* it sampled, the cluster counts the *nodes* that
/// reported. Sharing one type would have made "sampled" mean two different things.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Usage {
    /// Percent of ONE core, summed across sandboxes: 250.0 is two and a half cores busy.
    pub cpu_percent: f64,
    pub memory_bytes: u64,
    /// How many nodes contributed. Reported so a partial fleet — some agents new, some
    /// old — is visible as partial rather than passed off as the whole cluster.
    pub nodes_reporting: u32,
}

/// One node's committed load against what it advertises.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, schemars::JsonSchema)]
pub struct NodeLoad {
    pub name: String,
    pub ready: bool,
    /// Cordoned or draining — still carrying work, taking none.
    pub unschedulable: bool,
    pub cpu_used: f64,
    pub cpu_capacity: f64,
    pub memory_used: u64,
    pub memory_capacity: u64,
    /// Replicas the scheduler has placed here.
    pub replicas: usize,
    /// What this node measures its sandboxes to be using. `None` from an agent that does
    /// not report it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<fleet_api::kinds::NodeUsage>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, schemars::JsonSchema)]
pub struct Warning {
    pub namespace: String,
    pub reason: String,
    pub message: String,
    pub involved_kind: String,
    pub involved_name: String,
    /// Unix seconds, as the store stamps it.
    pub timestamp: u64,
}

/// CPU + memory a node has committed to the replicas placed on it, keyed by node name.
///
/// Derived rather than stored: writing this to each Node object would be a store write
/// per node per scheduling pass, which is exactly the per-tick churn the scale model
/// keeps off Raft. Deriving it costs a walk of every App's placement map — bounded by
/// apps × replicas, and apps are the low-churn side of the model.
pub fn allocation_by_node(apps: &[Object]) -> BTreeMap<String, Allocation> {
    let mut by_node: BTreeMap<String, Allocation> = BTreeMap::new();
    for app in apps {
        let spec: AppSpec = serde_json::from_value(app.spec.clone()).unwrap_or_default();
        let status: AppStatus = serde_json::from_value(app.status.clone()).unwrap_or_default();
        let (cpu, mem) = (
            spec.resources.cpu.unwrap_or(0.0),
            spec.resources.memory.unwrap_or(0),
        );
        for node in status.placement.values() {
            let a = by_node.entry(node.clone()).or_default();
            a.cpu_cores += cpu;
            a.memory_bytes = a.memory_bytes.saturating_add(mem);
        }
    }
    by_node
}

fn ready(node: &Object) -> bool {
    node.status
        .get("ready")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// Cordoned or draining — both mean "takes no new replicas".
fn unschedulable(node: &Object) -> bool {
    ["unschedulable", "draining"]
        .iter()
        .any(|f| node.spec.get(*f).and_then(|v| v.as_bool()) == Some(true))
}

fn created_at(o: &Object) -> u64 {
    o.metadata
        .creation_timestamp
        .as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// Build the rollup from already-listed objects. Pure, so the arithmetic is testable
/// without a store.
pub fn build(
    nodes: &[Object],
    apps: &[Object],
    events: &[Object],
    counts: BTreeMap<String, usize>,
    sandboxes: u64,
    resource_version: u64,
) -> Summary {
    let mut n = NodeCounts {
        total: nodes.len(),
        ..Default::default()
    };
    let mut capacity = Allocation::default();
    for node in nodes {
        if ready(node) {
            n.ready += 1;
            // Only ready nodes' capacity is usable, so only theirs is counted — an
            // operator reading "60% allocated" must not be reassured by headroom that
            // sits on nodes nothing can be scheduled onto.
            capacity.cpu_cores += node
                .status
                .get("cpu_cores")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            capacity.memory_bytes = capacity.memory_bytes.saturating_add(
                node.status
                    .get("memory_bytes")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
            );
        } else {
            n.not_ready += 1;
        }
        if unschedulable(node) {
            n.unschedulable += 1;
        }
    }

    let mut a = AppCounts {
        total: apps.len(),
        ..Default::default()
    };
    let mut r = ReplicaCounts::default();
    let mut degraded_apps: Vec<DegradedApp> = Vec::new();
    for app in apps {
        let st: AppStatus = serde_json::from_value(app.status.clone()).unwrap_or_default();
        // Desired comes from the SPEC. An App that has never been through the scheduler
        // has an empty status, and reading desired from there would report it as a
        // healthy 0/0 rather than the fully-pending App it is.
        let spec: AppSpec = serde_json::from_value(app.spec.clone()).unwrap_or_default();
        let desired = spec.replicas;
        r.desired += desired as u64;
        r.scheduled += st.scheduled_replicas as u64;
        r.ready += st.ready_replicas as u64;
        // A surge in one App cannot fill a shortfall in another.
        r.pending += desired.saturating_sub(st.scheduled_replicas) as u64;
        if st.ready_replicas >= desired {
            a.healthy += 1;
        } else {
            a.degraded += 1;
            degraded_apps.push(DegradedApp {
                namespace: app.metadata.namespace.clone(),
                name: app.metadata.name.clone(),
                desired,
                scheduled: st.scheduled_replicas,
                ready: st.ready_replicas,
            });
        }
    }
    // Worst first: the widest ready-vs-desired gap is what an operator opens first.
    degraded_apps.sort_by_key(|d| std::cmp::Reverse(d.desired.saturating_sub(d.ready)));
    degraded_apps.truncate(TOP_N);

    let by_node = allocation_by_node(apps);
    let allocated = by_node.values().fold(Allocation::default(), |mut acc, x| {
        acc.cpu_cores += x.cpu_cores;
        acc.memory_bytes = acc.memory_bytes.saturating_add(x.memory_bytes);
        acc
    });

    // Replicas per node, for the strip. Counted from the same placement walk rather than
    // a second one.
    let mut replicas_per_node: BTreeMap<String, usize> = BTreeMap::new();
    for app in apps {
        let st: AppStatus = serde_json::from_value(app.status.clone()).unwrap_or_default();
        for node in st.placement.into_values() {
            *replicas_per_node.entry(node).or_insert(0) += 1;
        }
    }

    let mut busiest_nodes: Vec<NodeLoad> = nodes
        .iter()
        .map(|n| {
            let name = n.metadata.name.clone();
            let alloc = by_node.get(&name).copied().unwrap_or_default();
            NodeLoad {
                ready: ready(n),
                unschedulable: unschedulable(n),
                cpu_used: alloc.cpu_cores,
                cpu_capacity: n
                    .status
                    .get("cpu_cores")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0),
                memory_used: alloc.memory_bytes,
                memory_capacity: n
                    .status
                    .get("memory_bytes")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
                replicas: replicas_per_node.get(&name).copied().unwrap_or(0),
                // Injected into the Node objects by `gather` from in-memory liveness,
                // so `build` stays a pure function of the objects it is handed.
                used: n
                    .status
                    .get("used")
                    .and_then(|v| serde_json::from_value(v.clone()).ok()),
                name,
            }
        })
        .collect();
    // Fullest first on the dominant resource — the machine about to run out is the one
    // worth a slot. A NOT-ready node sorts to the front regardless: it is the more urgent
    // fact about a cluster than any utilization figure.
    busiest_nodes.sort_by(|a, b| {
        let dominant = |n: &NodeLoad| {
            let c = if n.cpu_capacity > 0.0 {
                n.used.map_or(n.cpu_used, |u| u.cpu_percent / 100.0) / n.cpu_capacity
            } else {
                0.0
            };
            let m = if n.memory_capacity > 0 {
                n.used.map_or(n.memory_used, |u| u.memory_bytes) as f64 / n.memory_capacity as f64
            } else {
                0.0
            };
            c.max(m)
        };
        a.ready
            .cmp(&b.ready)
            .then(dominant(b).total_cmp(&dominant(a)))
            .then(a.name.cmp(&b.name))
    });
    // Cluster-wide measured usage, summed over the nodes that report any. Computed
    // BEFORE the strip is truncated, so it covers the whole fleet rather than the few
    // nodes that made the cut.
    let reporting: Vec<&NodeLoad> = busiest_nodes.iter().filter(|n| n.used.is_some()).collect();
    let cluster_used = (!reporting.is_empty()).then(|| {
        reporting.iter().fold(Usage::default(), |mut acc, n| {
            let u = n.used.unwrap_or_default();
            acc.cpu_percent += u.cpu_percent;
            acc.memory_bytes = acc.memory_bytes.saturating_add(u.memory_bytes);
            acc.nodes_reporting += 1;
            acc
        })
    });

    busiest_nodes.truncate(TOP_N);

    let mut warnings: Vec<Warning> = events
        .iter()
        .filter(|e| e.spec.get("type").and_then(|v| v.as_str()) == Some("Warning"))
        .map(|e| {
            let io = e.spec.get("involvedObject");
            let s = |v: Option<&serde_json::Value>, k: &str| {
                v.and_then(|v| v.get(k))
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string()
            };
            Warning {
                namespace: e.metadata.namespace.clone(),
                reason: s(Some(&e.spec), "reason"),
                message: s(Some(&e.spec), "message"),
                involved_kind: s(io, "kind"),
                involved_name: s(io, "name"),
                timestamp: created_at(e),
            }
        })
        .collect();
    warnings.sort_by_key(|w| std::cmp::Reverse(w.timestamp));
    warnings.truncate(TOP_N);

    Summary {
        nodes: n,
        apps: a,
        replicas: r,
        sandboxes,
        capacity,
        allocated,
        counts,
        degraded_apps,
        warnings,
        used: cluster_used,
        busiest_nodes,
        resource_version,
    }
}

/// Gather the rollup from the store: Nodes, Apps and Events in full, plus a count of
/// every other registered kind.
pub async fn gather(
    store: &Arc<dyn Store>,
    live: &crate::liveness::Liveness,
) -> Result<Summary, fleet_api::StoreError> {
    let mut nodes = store.list("Node", None).await?;
    // Match capacity: a down node's last heartbeat is not current usage.
    let mut sandboxes = 0;
    for n in nodes.items.iter_mut().filter(|n| ready(n)) {
        let view = live.read();
        if let Some(beat) = view.beat(&n.metadata.name) {
            sandboxes += beat.sandbox_count;
        }
        if let Some(u) = view.node_usage(&n.metadata.name) {
            n.status["used"] = serde_json::json!(u);
        }
    }
    let apps = store.list("App", None).await?;
    let events = store.list("Event", None).await?;

    let mut counts = BTreeMap::new();
    for k in fleet_api::registry() {
        // The three we already hold; listing them twice would double the scan.
        let n = match k.kind.as_str() {
            "Node" => nodes.items.len(),
            "App" => apps.items.len(),
            "Event" => events.items.len(),
            // A kind whose list fails (a custom kind deregistered mid-flight) counts 0
            // rather than failing the whole rollup — a nav badge is not worth a 500.
            _ => store
                .list(&k.kind, None)
                .await
                .map(|l| l.items.len())
                .unwrap_or(0),
        };
        counts.insert(k.plural.clone(), n);
    }

    // The newest of the three revisions: any of them may have moved last, and a client
    // watching from an older one would miss changes.
    let rv = nodes
        .resource_version
        .max(apps.resource_version)
        .max(events.resource_version);
    Ok(build(
        &nodes.items,
        &apps.items,
        &events.items,
        counts,
        sandboxes,
        rv,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, ready: bool, cpu: f64, mem: u64) -> Object {
        let mut o = Object::new("Node", name);
        o.status = serde_json::json!({ "ready": ready, "cpu_cores": cpu, "memory_bytes": mem });
        o
    }

    fn app(
        name: &str,
        replicas: u32,
        cpu: f64,
        mem: u64,
        placed: &[(&str, &str)],
        ready: u32,
    ) -> Object {
        let mut o = Object::new("App", name);
        o.spec = serde_json::json!({
            "image": "x:1", "replicas": replicas,
            "resources": { "cpu": cpu, "memory": mem },
        });
        let placement: BTreeMap<String, String> = placed
            .iter()
            .map(|(r, n)| (r.to_string(), n.to_string()))
            .collect();
        o.status = serde_json::json!({
            "replicas": replicas, "readyReplicas": ready,
            "scheduledReplicas": placed.len(), "placement": placement,
        });
        o
    }

    fn warning(reason: &str, at: u64) -> Object {
        let mut o = Object::new("Event", reason);
        o.metadata.creation_timestamp = Some(at.to_string());
        o.spec = serde_json::json!({
            "type": "Warning", "reason": reason, "message": "m",
            "involvedObject": { "kind": "App", "name": "web" },
        });
        o
    }

    #[test]
    fn counts_nodes_apps_and_replicas() {
        let nodes = vec![node("a", true, 8.0, 1000), node("b", false, 8.0, 1000)];
        let apps = vec![
            app("web", 2, 1.0, 100, &[("web-0", "a"), ("web-1", "a")], 2),
            app("api", 3, 2.0, 200, &[("api-0", "a")], 0),
        ];
        let s = build(&nodes, &apps, &[], BTreeMap::new(), 7, 42);

        assert_eq!(s.nodes.total, 2);
        assert_eq!(s.nodes.ready, 1);
        assert_eq!(s.nodes.not_ready, 1);
        assert_eq!(s.apps.healthy, 1);
        assert_eq!(s.apps.degraded, 1);
        assert_eq!(s.replicas.desired, 5);
        assert_eq!(s.replicas.scheduled, 3);
        assert_eq!(s.replicas.ready, 2);
        assert_eq!(s.replicas.pending, 2); // api-1, api-2 fit nowhere
        assert_eq!(s.sandboxes, 7);
        assert_eq!(s.resource_version, 42);
    }

    #[test]
    fn extra_placements_do_not_mask_pending_replicas() {
        let apps = [
            app("a", 1, 0.0, 0, &[("a-0", "n"), ("a-1", "n")], 1),
            app("b", 1, 0.0, 0, &[], 0),
        ];
        let s = build(&[], &apps, &[], BTreeMap::new(), 0, 0);
        assert_eq!(s.replicas.pending, 1);
    }

    /// Only READY nodes contribute capacity — headroom on a dead node is not headroom.
    #[test]
    fn capacity_counts_only_ready_nodes() {
        let nodes = vec![node("a", true, 8.0, 1000), node("b", false, 16.0, 9999)];
        let s = build(&nodes, &[], &[], BTreeMap::new(), 0, 0);
        assert_eq!(s.capacity.cpu_cores, 8.0);
        assert_eq!(s.capacity.memory_bytes, 1000);
    }

    /// Allocation is per placed replica, so an App with 2 replicas on one node commits
    /// twice its per-replica request.
    #[test]
    fn allocation_sums_per_placed_replica() {
        let apps = vec![
            app("web", 2, 1.5, 100, &[("web-0", "a"), ("web-1", "b")], 2),
            app("api", 1, 0.5, 50, &[("api-0", "a")], 1),
        ];
        let by_node = allocation_by_node(&apps);
        assert_eq!(by_node["a"].cpu_cores, 2.0); // web-0 + api-0
        assert_eq!(by_node["a"].memory_bytes, 150);
        assert_eq!(by_node["b"].cpu_cores, 1.5);

        let s = build(&[], &apps, &[], BTreeMap::new(), 0, 0);
        assert_eq!(s.allocated.cpu_cores, 3.5);
        assert_eq!(s.allocated.memory_bytes, 250);
    }

    /// An App the scheduler has never seen has an empty status. Desired must still come
    /// from its spec, or a fully-pending App reports as a healthy 0/0.
    #[test]
    fn unscheduled_app_is_degraded_not_healthy() {
        let mut a = Object::new("App", "fresh");
        a.spec = serde_json::json!({ "image": "x:1", "replicas": 3 });
        let s = build(&[], &[a], &[], BTreeMap::new(), 0, 0);
        assert_eq!(s.apps.degraded, 1);
        assert_eq!(s.apps.healthy, 0);
        assert_eq!(s.replicas.desired, 3);
        assert_eq!(s.replicas.pending, 3);
        assert_eq!(s.degraded_apps[0].name, "fresh");
    }

    /// The whole point of the endpoint: the response does not grow with the cluster.
    #[test]
    fn top_n_lists_are_capped() {
        let apps: Vec<Object> = (0..TOP_N * 5)
            .map(|i| app(&format!("app-{i}"), 3, 1.0, 1, &[], 0))
            .collect();
        let events: Vec<Object> = (0..TOP_N * 5)
            .map(|i| warning(&format!("w{i}"), i as u64))
            .collect();
        let s = build(&[], &apps, &events, BTreeMap::new(), 0, 0);
        assert_eq!(s.degraded_apps.len(), TOP_N);
        assert_eq!(s.warnings.len(), TOP_N);
        assert_eq!(
            s.apps.degraded,
            TOP_N * 5,
            "the COUNT is still the true total"
        );
    }

    /// The node strip: fullest first, but a not-ready node outranks any utilization
    /// figure — "this machine is gone" is the more urgent fact about a cluster.
    #[test]
    fn busiest_nodes_rank_trouble_above_fullness() {
        let mut down = node("down", false, 8.0, 1000);
        down.status["ready"] = serde_json::json!(false);
        let nodes = vec![
            node("idle", true, 8.0, 1000),
            node("full", true, 8.0, 1000),
            down,
        ];
        let apps = vec![app(
            "web",
            6,
            1.0,
            100,
            &[
                ("web-0", "full"),
                ("web-1", "full"),
                ("web-2", "full"),
                ("web-3", "full"),
                ("web-4", "full"),
                ("web-5", "full"),
            ],
            6,
        )];
        let s = build(&nodes, &apps, &[], BTreeMap::new(), 0, 0);

        assert_eq!(
            s.busiest_nodes
                .iter()
                .map(|n| n.name.as_str())
                .collect::<Vec<_>>(),
            ["down", "full", "idle"],
        );
        let full = &s.busiest_nodes[1];
        assert_eq!(full.cpu_used, 6.0);
        assert_eq!(full.cpu_capacity, 8.0);
        assert_eq!(full.replicas, 6);
        // An idle node still appears, with zeros — absent would read as "no such node".
        assert_eq!(s.busiest_nodes[2].cpu_used, 0.0);
        assert_eq!(s.busiest_nodes[2].replicas, 0);
    }

    /// The strip is a bounded slice, like every other list here: it must not grow with
    /// the cluster, or the response it lives in stops being bounded.
    #[test]
    fn the_node_strip_is_capped() {
        let nodes: Vec<Object> = (0..TOP_N * 4)
            .map(|i| node(&format!("node-{i:03}"), true, 8.0, 1000))
            .collect();
        let s = build(&nodes, &[], &[], BTreeMap::new(), 0, 0);
        assert_eq!(s.busiest_nodes.len(), TOP_N);
        assert_eq!(
            s.nodes.total,
            TOP_N * 4,
            "the COUNT is still the true total"
        );
    }

    /// Measured usage is a different question from committed capacity, and a cluster
    /// where no App declares `resources` answers the second with zero however busy it is.
    /// The two must never be conflated.
    #[test]
    fn measured_usage_is_reported_separately_from_reservations() {
        let mut a = node("a", true, 8.0, 1000);
        a.status["used"] = serde_json::json!({
            "cpu_percent": 150.0, "memory_bytes": 400, "sampled": 2,
        });
        let mut b = node("b", true, 8.0, 1000);
        b.status["used"] = serde_json::json!({
            "cpu_percent": 25.0, "memory_bytes": 600, "sampled": 1,
        });
        // Apps declaring nothing — exactly the case that makes `allocated` zero.
        let apps = vec![app("web", 2, 0.0, 0, &[("web-0", "a"), ("web-1", "b")], 2)];
        let s = build(&[a, b], &apps, &[], BTreeMap::new(), 0, 0);

        assert_eq!(s.busiest_nodes[0].name, "b");
        assert_eq!(s.allocated.cpu_cores, 0.0, "nothing was reserved");
        let used = s.used.expect("measured usage is reported");
        assert_eq!(used.cpu_percent, 175.0);
        assert_eq!(used.memory_bytes, 1000);
        assert_eq!(used.nodes_reporting, 2);
    }

    /// A fleet of agents too old to report usage must read as "not measured", never as an
    /// idle cluster — the difference decides whether an operator goes looking for a
    /// problem or for a missing upgrade.
    #[test]
    fn a_fleet_that_reports_no_usage_says_so_rather_than_zero() {
        let s = build(
            &[node("a", true, 8.0, 1000)],
            &[],
            &[],
            BTreeMap::new(),
            0,
            0,
        );
        assert_eq!(s.used, None);
        assert_eq!(s.busiest_nodes[0].used, None);
    }

    /// Partial rollouts are normal: some agents upgraded, some not. The total says how
    /// many nodes it covers, so it is never mistaken for the whole fleet.
    #[test]
    fn a_partly_reporting_fleet_says_how_many_nodes_it_covers() {
        let mut new = node("new", true, 8.0, 1000);
        new.status["used"] = serde_json::json!({
            "cpu_percent": 50.0, "memory_bytes": 10, "sampled": 1,
        });
        let s = build(
            &[new, node("old", true, 8.0, 1000)],
            &[],
            &[],
            BTreeMap::new(),
            0,
            0,
        );
        let used = s.used.expect("some node reported");
        assert_eq!(used.nodes_reporting, 1, "one of two nodes reports");
        assert_eq!(s.nodes.total, 2);
    }

    /// The cluster total covers every node, not only the few that made the bounded strip.
    #[test]
    fn cluster_usage_covers_nodes_beyond_the_strip() {
        let nodes: Vec<Object> = (0..TOP_N * 2)
            .map(|i| {
                let mut n = node(&format!("node-{i:03}"), true, 8.0, 1000);
                n.status["used"] = serde_json::json!({
                    "cpu_percent": 10.0, "memory_bytes": 1, "sampled": 1,
                });
                n
            })
            .collect();
        let s = build(&nodes, &[], &[], BTreeMap::new(), 0, 0);

        assert_eq!(s.busiest_nodes.len(), TOP_N, "the strip is still bounded");
        let used = s.used.expect("reported");
        assert_eq!(used.nodes_reporting, (TOP_N * 2) as u32);
        assert_eq!(used.cpu_percent, (TOP_N * 2) as f64 * 10.0);
    }

    /// Warnings are newest-first, and Normal events never appear.
    #[test]
    fn warnings_are_newest_first_and_exclude_normal() {
        let mut normal = Object::new("Event", "sched");
        normal.metadata.creation_timestamp = Some("999".into());
        normal.spec = serde_json::json!({ "type": "Normal", "reason": "Scheduled" });
        let events = vec![warning("old", 10), normal, warning("new", 20)];
        let s = build(&[], &[], &events, BTreeMap::new(), 0, 0);
        assert_eq!(s.warnings.len(), 2);
        assert_eq!(s.warnings[0].reason, "new");
        assert_eq!(s.warnings[1].reason, "old");
        assert_eq!(s.warnings[0].involved_name, "web");
    }

    /// Cordoned and draining both mean "takes no new replicas", and a node can be both
    /// unschedulable and ready — it keeps running what it has.
    #[test]
    fn cordoned_and_draining_nodes_are_unschedulable() {
        let mut cordoned = node("a", true, 1.0, 1);
        cordoned.spec = serde_json::json!({ "unschedulable": true });
        let mut draining = node("b", true, 1.0, 1);
        draining.spec = serde_json::json!({ "draining": true });
        let s = build(
            &[cordoned, draining, node("c", true, 1.0, 1)],
            &[],
            &[],
            BTreeMap::new(),
            0,
            0,
        );
        assert_eq!(s.nodes.unschedulable, 2);
        assert_eq!(s.nodes.ready, 3);
    }
}
