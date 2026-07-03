//! The scheduler — a control-plane loop that assigns each App replica to a ready
//! Node and records the placement in the App's status. It is the *single writer*
//! of App status; agents read placement and run their share (and own their Node's
//! status). Placement is stored compactly as one map per App (object count scales
//! with Apps + Nodes, never with sandbox count — §14, Flaw #1).

use fleet_api::kinds::AppSpec;
use fleet_api::{Object, Store};
use std::collections::BTreeMap;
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

/// A node is schedulable if it advertises `ready` and its heartbeat is fresh.
fn is_live(node: &Object, now: u64) -> bool {
    let ready = node.status.get("ready").and_then(|v| v.as_bool()).unwrap_or(false);
    let fresh = node
        .status
        .get("heartbeat")
        .and_then(|v| v.as_u64())
        .is_some_and(|hb| now.saturating_sub(hb) < LEASE_TIMEOUT_SECS);
    ready && fresh
}

/// One scheduling pass: for every App, keep still-valid placements, (re)assign any
/// missing replicas round-robin across live nodes, drop stale ones, and write the
/// updated status only when it changed. Returns the number of Apps updated.
pub async fn schedule(store: &Arc<dyn Store>) -> anyhow::Result<usize> {
    let now = now_secs();
    let all_nodes = store.list("Node", None).await?;
    let ready_nodes: Vec<String> = all_nodes
        .items
        .iter()
        .filter(|n| is_live(n, now))
        .map(|n| n.metadata.name.clone())
        .collect();

    // Mark dead nodes (ready but heartbeat stale) NotReady, so `get nodes` reflects
    // reality. Safe single write — the failed agent won't be writing to conflict.
    for n in &all_nodes.items {
        let ready = n.status.get("ready").and_then(|v| v.as_bool()).unwrap_or(false);
        if ready && !is_live(n, now) {
            let mut nn = n.clone();
            nn.status["ready"] = serde_json::json!(false);
            let _ = store.update(nn).await;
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

    let apps = store.list("App", None).await?;
    let mut changed = 0;
    let mut rr = 0usize; // round-robin cursor across apps

    for app in &apps.items {
        let spec: AppSpec = serde_json::from_value(app.spec.clone()).unwrap_or_default();
        let name = &app.metadata.name;

        let mut placement: BTreeMap<String, String> = app
            .status
            .get("placement")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        // Drop placements for replicas beyond the desired count or on dead nodes.
        placement.retain(|replica, node| {
            let idx_ok = replica
                .strip_prefix(&format!("{name}-"))
                .and_then(|s| s.parse::<u32>().ok())
                .is_some_and(|i| i < spec.replicas);
            idx_ok && ready_nodes.contains(node)
        });

        // Assign any unplaced replicas round-robin (only if we have nodes).
        if !ready_nodes.is_empty() {
            for i in 0..spec.replicas {
                let replica = format!("{name}-{i}");
                placement.entry(replica).or_insert_with(|| {
                    let n = ready_nodes[rr % ready_nodes.len()].clone();
                    rr += 1;
                    n
                });
            }
        }

        let placed = placement.len();
        let new_status = serde_json::json!({
            "replicas": spec.replicas,
            "readyReplicas": placed,
            "placement": placement,
        });
        if app.status != new_status {
            let mut a: Object = app.clone();
            a.status = new_status;
            let _ = store.update(a).await; // conflicts resolve next pass
            crate::events::emit(
                store,
                "Normal",
                "Scheduled",
                "App",
                name,
                &app.metadata.namespace,
                &format!("placed {placed} replica(s) across {} node(s)", ready_nodes.len().max(1)),
            )
            .await;
            changed += 1;
        }
    }
    Ok(changed)
}

/// Run the scheduler continuously: react to App/Node changes + resync on a tick.
pub async fn run(store: Arc<dyn Store>, resync: std::time::Duration) {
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
        match schedule(&store).await {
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

        schedule(&store).await.unwrap();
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
        schedule(&store).await.unwrap();
        assert_eq!(placement(&store.get("App", "default", "web").await.unwrap()).len(), 3);

        // no changes -> no writes (stable)
        assert_eq!(schedule(&store).await.unwrap(), 0, "idempotent");

        // scale down to 1
        let mut a = store.get("App", "default", "web").await.unwrap();
        a.spec["replicas"] = serde_json::json!(1);
        store.update(a).await.unwrap();
        schedule(&store).await.unwrap();
        assert_eq!(placement(&store.get("App", "default", "web").await.unwrap()).len(), 1);
    }

    #[tokio::test]
    async fn no_ready_nodes_leaves_unplaced() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        app(&store, "web", 2).await;
        schedule(&store).await.unwrap();
        assert!(placement(&store.get("App", "default", "web").await.unwrap()).is_empty());
    }

    #[tokio::test]
    async fn dead_node_replicas_are_rescheduled() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node(&store, "a", true).await;
        node(&store, "b", true).await;
        app(&store, "web", 4).await;
        schedule(&store).await.unwrap();
        let p = placement(&store.get("App", "default", "web").await.unwrap());
        assert!(p.values().any(|n| n == "a"), "some replicas on a");

        // node 'a' dies: its heartbeat goes stale.
        set_heartbeat(&store, "a", now_secs().saturating_sub(60)).await;
        schedule(&store).await.unwrap();
        let p = placement(&store.get("App", "default", "web").await.unwrap());
        assert_eq!(p.len(), 4, "all replicas still placed");
        assert!(p.values().all(|n| n == "b"), "everything moved to the live node");
        // the dead node is marked NotReady for observability
        let a = store.get("Node", "default", "a").await.unwrap();
        assert_eq!(a.status["ready"], false);
    }
}
