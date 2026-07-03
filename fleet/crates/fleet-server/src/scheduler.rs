//! The scheduler — a control-plane loop that assigns each App replica to a ready
//! Node and records the placement in the App's status. It is the *single writer*
//! of App status; agents read placement and run their share (and own their Node's
//! status). Placement is stored compactly as one map per App (object count scales
//! with Apps + Nodes, never with sandbox count — §14, Flaw #1).

use crate::liveness::Liveness;
use fleet_api::kinds::AppSpec;
use fleet_api::{Object, Store};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// A node whose heartbeat is older than this (seconds) is treated as dead, and its
/// replicas are rescheduled onto live nodes.
const LEASE_TIMEOUT_SECS: u64 = 15;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A node is live if its heartbeat is fresh — from the in-memory liveness feed
/// (per-tick, never the store — §14) or, as a fallback during the
/// registration→first-heartbeat gap, from the stored `heartbeat` field.
fn is_live(node: &Object, now: u64, live: &Liveness) -> bool {
    if live.fresh(&node.metadata.name, LEASE_TIMEOUT_SECS) {
        return true;
    }
    node.status
        .get("heartbeat")
        .and_then(|v| v.as_u64())
        .is_some_and(|hb| now.saturating_sub(hb) < LEASE_TIMEOUT_SECS)
}

/// One scheduling pass: for every App, keep still-valid placements, (re)assign any
/// missing replicas round-robin across live nodes, drop stale ones, and write the
/// updated status only when it changed. Returns the number of Apps updated.
pub async fn schedule(store: &Arc<dyn Store>, live: &Liveness) -> anyhow::Result<usize> {
    let now = now_secs();
    let all_nodes = store.list("Node", None).await?;
    let ready_nodes: Vec<String> = all_nodes
        .items
        .iter()
        .filter(|n| is_live(n, now, live))
        .map(|n| n.metadata.name.clone())
        .collect();

    // Sync each Node's durable ready flag + sandbox_count to the live reality — but
    // only on a *change* (never per-tick), so heartbeats don't touch the store.
    for n in &all_nodes.items {
        let alive = is_live(n, now, live);
        let stored_ready = n.status.get("ready").and_then(|v| v.as_bool()).unwrap_or(false);
        let live_sc = live.beat(&n.metadata.name).map(|b| b.sandbox_count);
        let stored_sc = n.status.get("sandbox_count").and_then(|v| v.as_u64());
        let sc_changed = live_sc.is_some() && live_sc != stored_sc;
        if alive == stored_ready && !sc_changed {
            continue;
        }
        let mut nn = n.clone();
        nn.status["ready"] = serde_json::json!(alive);
        if let Some(c) = live_sc {
            nn.status["sandbox_count"] = serde_json::json!(c);
        }
        let _ = store.update(nn).await;
        if !alive && stored_ready {
            crate::events::emit(
                store,
                "Warning",
                "NodeNotReady",
                "Node",
                &n.metadata.name,
                "default",
                "node heartbeat expired; rescheduling its replicas",
            )
            .await;
        }
    }

    // Capacity of each live node (cpu cores, memory bytes). A missing/zero value
    // means "unknown" -> treated as unlimited (backward compatible; agents report
    // real capacity, so limits apply when both request and capacity are set).
    let caps: BTreeMap<String, (f64, u64)> = all_nodes
        .items
        .iter()
        .filter(|n| ready_nodes.contains(&n.metadata.name))
        .map(|n| {
            let cpu = n.status.get("cpu_cores").and_then(|v| v.as_f64()).filter(|c| *c > 0.0);
            let mem = n.status.get("memory_bytes").and_then(|v| v.as_u64()).filter(|m| *m > 0);
            (
                n.metadata.name.clone(),
                (cpu.unwrap_or(f64::MAX), mem.unwrap_or(u64::MAX)),
            )
        })
        .collect();
    // Running allocation per node (cpu, mem) + replica count, seeded from valid
    // placements. The count spreads load when resource requests are absent/equal.
    let mut alloc: BTreeMap<String, (f64, u64)> =
        ready_nodes.iter().map(|n| (n.clone(), (0.0, 0))).collect();
    let mut count: BTreeMap<String, usize> = ready_nodes.iter().map(|n| (n.clone(), 0)).collect();

    let apps = store.list("App", None).await?;
    let requests: Vec<(f64, u64)> = apps
        .items
        .iter()
        .map(|a| {
            let s: AppSpec = serde_json::from_value(a.spec.clone()).unwrap_or_default();
            (s.resources.cpu.unwrap_or(0.0), s.resources.memory.unwrap_or(0))
        })
        .collect();

    // Pass 1: keep still-valid placements, accumulating their resource usage per node.
    let mut placements: Vec<BTreeMap<String, String>> = Vec::with_capacity(apps.items.len());
    for (i, app) in apps.items.iter().enumerate() {
        let replicas = requests_replicas(app);
        let name = &app.metadata.name;
        let mut placement: BTreeMap<String, String> = app
            .status
            .get("placement")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        placement.retain(|replica, node| {
            let idx_ok = replica
                .strip_prefix(&format!("{name}-"))
                .and_then(|s| s.parse::<u32>().ok())
                .is_some_and(|i| i < replicas);
            idx_ok && ready_nodes.contains(node)
        });
        for node in placement.values() {
            if let Some(a) = alloc.get_mut(node) {
                a.0 += requests[i].0;
                a.1 += requests[i].1;
            }
            *count.entry(node.clone()).or_insert(0) += 1;
        }
        placements.push(placement);
    }

    // Pass 2: assign unplaced replicas to the least-loaded node that fits (bin-pack
    // + spread). A replica that fits nowhere stays pending.
    for (i, app) in apps.items.iter().enumerate() {
        let (name, replicas) = (&app.metadata.name, requests_replicas(app));
        let req = requests[i];
        for r in 0..replicas {
            let replica = format!("{name}-{r}");
            if placements[i].contains_key(&replica) {
                continue;
            }
            // Least-loaded fitting node: by used cpu, then by replica count (spread).
            let best = ready_nodes
                .iter()
                .filter(|n| {
                    let (ac, am) = alloc[*n];
                    let (cc, cm) = caps[*n];
                    ac + req.0 <= cc && am.saturating_add(req.1) <= cm
                })
                .min_by(|a, b| {
                    alloc[*a]
                        .0
                        .partial_cmp(&alloc[*b].0)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then(count[*a].cmp(&count[*b]))
                })
                .cloned();
            if let Some(node) = best {
                let a = alloc.get_mut(&node).unwrap();
                a.0 += req.0;
                a.1 += req.1;
                *count.get_mut(&node).unwrap() += 1;
                placements[i].insert(replica, node);
            }
        }
    }

    // Write updated status per App (only on change) + emit a Scheduled event.
    let mut changed = 0;
    for (i, app) in apps.items.iter().enumerate() {
        let placement = &placements[i];
        let placed = placement.len();
        let nodes: BTreeSet<&String> = placement.values().collect();
        let new_status = serde_json::json!({
            "replicas": requests_replicas(app),
            "readyReplicas": placed,
            "placement": placement,
        });
        if app.status != new_status {
            let mut a: Object = app.clone();
            a.status = new_status;
            let _ = store.update(a).await;
            crate::events::emit(
                store,
                "Normal",
                "Scheduled",
                "App",
                &app.metadata.name,
                &app.metadata.namespace,
                &format!("placed {placed} replica(s) across {} node(s)", nodes.len().max(1)),
            )
            .await;
            changed += 1;
        }
    }
    Ok(changed)
}

fn requests_replicas(app: &Object) -> u32 {
    serde_json::from_value::<AppSpec>(app.spec.clone())
        .map(|s| s.replicas)
        .unwrap_or(1)
}

/// Run the scheduler continuously: react to App/Node changes + resync on a tick.
pub async fn run(store: Arc<dyn Store>, live: Liveness, resync: std::time::Duration) {
    use tokio_stream::StreamExt;
    let mut apps = store.watch("App");
    let mut nodes = store.watch("Node");
    let mut tick = tokio::time::interval(resync);
    tracing::info!("scheduler started");
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = apps.next() => {}
            _ = nodes.next() => {}
        }
        match schedule(&store, &live).await {
            Ok(n) if n > 0 => tracing::info!(apps = n, "scheduled"),
            Ok(_) => {}
            Err(e) => tracing::warn!("schedule error: {e:#}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_api::{kinds::AppSpec, MemoryStore};

    async fn node(store: &Arc<dyn Store>, name: &str, ready: bool) {
        let mut n = Object::new("Node", name);
        // ready nodes get a fresh heartbeat; "not ready" test nodes get none.
        n.status = serde_json::json!({ "ready": ready, "heartbeat": if ready { now_secs() } else { 0 } });
        store.create(n).await.unwrap();
    }

    async fn set_heartbeat(store: &Arc<dyn Store>, name: &str, hb: u64) {
        let mut n = store.get("Node", "default", name).await.unwrap();
        n.status["heartbeat"] = serde_json::json!(hb);
        store.update(n).await.unwrap();
    }
    async fn app(store: &Arc<dyn Store>, name: &str, replicas: u32) {
        store
            .create(Object::new("App", name).with_spec(&AppSpec {
                image: "x:1".into(),
                replicas,
                ..Default::default()
            }))
            .await
            .unwrap();
    }
    fn placement(o: &Object) -> BTreeMap<String, String> {
        serde_json::from_value(o.status["placement"].clone()).unwrap()
    }

    #[tokio::test]
    async fn spreads_replicas_across_ready_nodes() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node(&store, "a", true).await;
        node(&store, "b", true).await;
        node(&store, "c", false).await; // not ready -> never assigned
        app(&store, "web", 4).await;

        schedule(&store, &Liveness::default()).await.unwrap();
        let p = placement(&store.get("App", "default", "web").await.unwrap());
        assert_eq!(p.len(), 4, "all replicas placed");
        assert!(p.values().all(|n| n == "a" || n == "b"), "only ready nodes used");
        // round-robin -> both nodes get some
        assert!(p.values().any(|n| n == "a") && p.values().any(|n| n == "b"));
    }

    #[tokio::test]
    async fn scale_down_drops_extra_placements_and_is_idempotent() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node(&store, "a", true).await;
        app(&store, "web", 3).await;
        schedule(&store, &Liveness::default()).await.unwrap();
        assert_eq!(placement(&store.get("App", "default", "web").await.unwrap()).len(), 3);

        // no changes -> no writes (stable)
        assert_eq!(schedule(&store, &Liveness::default()).await.unwrap(), 0, "idempotent");

        // scale down to 1
        let mut a = store.get("App", "default", "web").await.unwrap();
        a.spec["replicas"] = serde_json::json!(1);
        store.update(a).await.unwrap();
        schedule(&store, &Liveness::default()).await.unwrap();
        assert_eq!(placement(&store.get("App", "default", "web").await.unwrap()).len(), 1);
    }

    async fn node_cap(store: &Arc<dyn Store>, name: &str, cpu: f64) {
        let mut n = Object::new("Node", name);
        n.status = serde_json::json!({ "ready": true, "heartbeat": now_secs(), "cpu_cores": cpu });
        store.create(n).await.unwrap();
    }
    async fn app_cpu(store: &Arc<dyn Store>, name: &str, replicas: u32, cpu: f64) {
        store
            .create(Object::new("App", name).with_spec(&AppSpec {
                image: "x:1".into(),
                replicas,
                resources: fleet_api::kinds::Resources { cpu: Some(cpu), ..Default::default() },
                ..Default::default()
            }))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn respects_cpu_capacity_and_leaves_the_rest_pending() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node_cap(&store, "a", 2.0).await; // room for 2 x 1-cpu replicas
        node_cap(&store, "b", 2.0).await;
        app_cpu(&store, "web", 6, 1.0).await; // 6 x 1 cpu; total capacity is 4

        schedule(&store, &Liveness::default()).await.unwrap();
        let p = placement(&store.get("App", "default", "web").await.unwrap());
        assert_eq!(p.len(), 4, "only 4 fit (2 per node); 2 stay pending");
        let on_a = p.values().filter(|n| *n == "a").count();
        let on_b = p.values().filter(|n| *n == "b").count();
        assert_eq!((on_a, on_b), (2, 2), "packed to capacity, spread evenly");
    }

    #[tokio::test]
    async fn no_ready_nodes_leaves_unplaced() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        app(&store, "web", 2).await;
        schedule(&store, &Liveness::default()).await.unwrap();
        assert!(placement(&store.get("App", "default", "web").await.unwrap()).is_empty());
    }

    #[tokio::test]
    async fn dead_node_replicas_are_rescheduled() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node(&store, "a", true).await;
        node(&store, "b", true).await;
        app(&store, "web", 4).await;
        schedule(&store, &Liveness::default()).await.unwrap();
        let p = placement(&store.get("App", "default", "web").await.unwrap());
        assert!(p.values().any(|n| n == "a"), "some replicas on a");

        // node 'a' dies: its heartbeat goes stale.
        set_heartbeat(&store, "a", now_secs().saturating_sub(60)).await;
        schedule(&store, &Liveness::default()).await.unwrap();
        let p = placement(&store.get("App", "default", "web").await.unwrap());
        assert_eq!(p.len(), 4, "all replicas still placed");
        assert!(p.values().all(|n| n == "b"), "everything moved to the live node");
        // the dead node is marked NotReady for observability
        let a = store.get("Node", "default", "a").await.unwrap();
        assert_eq!(a.status["ready"], false);
    }
}
