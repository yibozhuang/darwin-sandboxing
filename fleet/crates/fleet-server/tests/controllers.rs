// SPDX-License-Identifier: MIT

//! End-to-end test of the control-plane controllers running together against a store:
//! scheduler, service, network, and subnet loops reconcile an App the whole way from
//! "created" to "placed + subnet + network cidr + Service endpoints". Covers the
//! `run()` loops (watch + tick) that the single-pass unit tests don't reach.

use fleet_api::kinds::AppSpec;
use fleet_api::{MemoryStore, Object, Store};
use fleet_server::liveness::Liveness;
use fleet_server::{network, scheduler, service, subnet};
use std::sync::Arc;
use std::time::Duration;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Poll an async predicate until true or a timeout.
async fn eventually<F, Fut>(mut f: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..100 {
        if f().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    false
}

#[tokio::test]
async fn controllers_reconcile_an_app_end_to_end() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let live = Liveness::default();
    let tick = Duration::from_millis(60);
    tokio::spawn(scheduler::run(
        store.clone(),
        live.clone(),
        tick,
        Default::default(),
    ));
    tokio::spawn(service::run(store.clone(), live.clone(), tick));
    tokio::spawn(network::run(store.clone(), tick));
    tokio::spawn(subnet::run(store.clone(), tick));

    // a ready node (fresh heartbeat via liveness, so the scheduler treats it live)
    live.record("node-a", 0, Default::default(), Default::default());
    let mut node = Object::new("Node", "node-a");
    node.status = serde_json::json!({ "ready": true, "heartbeat": now_secs(), "cpu_cores": 8.0 });
    store.create(node).await.unwrap();

    // an App with a port + a network reference
    let app = Object::new("App", "web").with_spec(&AppSpec {
        image: "web:1".into(),
        replicas: 2,
        ports: vec![8080],
        networks: vec!["net1".into()],
        ..Default::default()
    });
    store.create(app).await.unwrap();
    // (the network controller creates the Network "net1" itself, from the App's reference)

    // scheduler places both replicas on the node
    let s = store.clone();
    assert!(
        eventually(|| {
            let s = s.clone();
            async move {
                s.get("App", "default", "web").await.ok().and_then(|a| {
                    a.status
                        .get("placement")
                        .and_then(|p| p.as_object().map(|m| m.len()))
                }) == Some(2)
            }
        })
        .await,
        "scheduler placed 2 replicas"
    );

    // subnet controller gives the node a /24
    let s = store.clone();
    assert!(
        eventually(|| {
            let s = s.clone();
            async move {
                s.get("Node", "default", "node-a")
                    .await
                    .ok()
                    .is_some_and(|n| n.status.get("subnet").is_some())
            }
        })
        .await,
        "subnet assigned to node"
    );

    // network controller assigns net1 a cidr (it's referenced by the App)
    let s = store.clone();
    assert!(
        eventually(|| {
            let s = s.clone();
            async move {
                s.get("Network", "default", "net1")
                    .await
                    .ok()
                    .is_some_and(|n| n.status.get("cidr").is_some())
            }
        })
        .await,
        "network cidr assigned"
    );

    // the node now reports its sandboxes' overlay IPs + readiness (as the agent would)
    live.record(
        "node-a",
        2,
        [
            ("web-0".to_string(), "100.64.0.2".to_string()),
            ("web-1".to_string(), "100.64.0.3".to_string()),
        ]
        .into(),
        ["web-0".to_string(), "web-1".to_string()].into(),
    );

    // service controller builds the Service with those (ready) endpoints
    let s = store.clone();
    assert!(
        eventually(|| {
            let s = s.clone();
            async move {
                s.get("Service", "default", "web")
                    .await
                    .ok()
                    .and_then(|svc| {
                        svc.status
                            .get("endpoints")
                            .and_then(|e| e.as_array().map(|a| a.len()))
                    })
                    .unwrap_or(0)
                    == 2
            }
        })
        .await,
        "service endpoints built from reported overlay IPs"
    );
}

/// `readyReplicas` must report what the agents actually run, never what the scheduler
/// merely planned. It used to be set to the placement count, so an App whose replicas all
/// failed to start (bad image, failing pull, crash-loop) still displayed "N/N READY" —
/// the worst lie an orchestrator can tell an operator. Placement is intent;
/// liveness (agent heartbeats) is the truth.
#[tokio::test]
async fn ready_replicas_reflect_reality_not_placement() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let live = Liveness::default();
    let tick = Duration::from_millis(60);
    tokio::spawn(scheduler::run(
        store.clone(),
        live.clone(),
        tick,
        Default::default(),
    ));

    // A live node, and an App with 2 replicas.
    live.record("node-a", 0, Default::default(), Default::default());
    let mut node = Object::new("Node", "node-a");
    node.status = serde_json::json!({ "ready": true, "heartbeat": now_secs(), "cpu_cores": 8.0 });
    store.create(node).await.unwrap();
    let app = Object::new("App", "web").with_spec(&AppSpec {
        image: "web:1".into(),
        replicas: 2,
        ..Default::default()
    });
    store.create(app).await.unwrap();

    // The scheduler places both...
    let placed = eventually(|| async {
        store
            .get("App", "default", "web")
            .await
            .map(|a| a.status.get("scheduledReplicas").and_then(|v| v.as_u64()) == Some(2))
            .unwrap_or(false)
    })
    .await;
    assert!(placed, "scheduler should place both replicas");

    // ...but the agent reports NOTHING running (e.g. the image won't pull), so ready is 0.
    let a = store.get("App", "default", "web").await.unwrap();
    assert_eq!(
        a.status.get("readyReplicas").and_then(|v| v.as_u64()),
        Some(0),
        "nothing is running, so READY must be 0 — not the placement count"
    );

    // Now the agent heartbeats that one replica is up and healthy.
    let placement: std::collections::BTreeMap<String, String> =
        serde_json::from_value(a.status.get("placement").unwrap().clone()).unwrap();
    let one = placement.keys().next().unwrap().clone();
    live.record("node-a", 1, Default::default(), [one].into_iter().collect());
    let one_ready = eventually(|| async {
        store
            .get("App", "default", "web")
            .await
            .map(|a| a.status.get("readyReplicas").and_then(|v| v.as_u64()) == Some(1))
            .unwrap_or(false)
    })
    .await;
    assert!(one_ready, "READY must follow what the agent reports (1/2)");
}
