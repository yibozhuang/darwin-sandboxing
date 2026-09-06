// SPDX-License-Identifier: MIT

//! Integration tests for RemoteStore + register_node: run a real apiserver in-process
//! and drive the agent's HTTP store client against it (CRUD, watch/SSE, error mapping,
//! node registration). Covers fleet-agent/src/remote.rs end to end.

use fleet_agent::{register_node, RemoteStore};
use fleet_api::kinds::AppSpec;
use fleet_api::{MemoryStore, Object, Store, StoreError};
use std::sync::Arc;
use std::time::Duration;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn start_server() -> String {
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    tokio::spawn(async move {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        fleet_server::serve(&addr, store).await.unwrap();
    });
    let base = format!("http://127.0.0.1:{port}");
    for _ in 0..200 {
        let b = base.clone();
        let up =
            tokio::task::spawn_blocking(move || ureq::get(&format!("{b}/healthz")).call().is_ok())
                .await
                .unwrap();
        if up {
            return base;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("server never came up");
}

fn app(name: &str, replicas: u32) -> Object {
    Object::new("App", name).with_spec(&AppSpec {
        image: "web:1".into(),
        replicas,
        ..Default::default()
    })
}

#[tokio::test]
async fn remote_store_crud_and_error_mapping() {
    let base = start_server().await;
    let store: Arc<dyn Store> = Arc::new(RemoteStore::new(&base));

    // create + get + list
    store.create(app("web", 2)).await.unwrap();
    let got = store.get("App", "default", "web").await.unwrap();
    assert_eq!(got.spec["replicas"], 2);
    assert_eq!(store.list("App", None).await.unwrap().items.len(), 1);

    // update
    let mut u = got;
    u.spec["replicas"] = serde_json::json!(5);
    store.update(u).await.unwrap();
    assert_eq!(
        store.get("App", "default", "web").await.unwrap().spec["replicas"],
        5
    );

    // delete then get -> NotFound
    store.delete("App", "default", "web").await.unwrap();
    assert!(matches!(
        store.get("App", "default", "web").await,
        Err(StoreError::NotFound { .. })
    ));

    // duplicate create -> Conflict
    store.create(app("dup", 1)).await.unwrap();
    assert!(matches!(
        store.create(app("dup", 1)).await,
        Err(StoreError::Conflict(_))
    ));
}

#[tokio::test]
async fn register_node_creates_and_updates_node() {
    let base = start_server().await;
    let store: Arc<dyn Store> = Arc::new(RemoteStore::new(&base));

    // first registration creates the Node
    let b = base.clone();
    tokio::task::spawn_blocking(move || register_node(&b, "node-a", "10.0.0.1", None).unwrap())
        .await
        .unwrap();
    let n = store.get("Node", "default", "node-a").await.unwrap();
    assert_eq!(n.status["address"], "10.0.0.1");

    // cordon it, then re-register: the merge preserves operator-set spec (409 path)
    let mut cordoned = n;
    cordoned.spec = serde_json::json!({ "unschedulable": true });
    store.update(cordoned).await.unwrap();
    let b = base.clone();
    tokio::task::spawn_blocking(move || register_node(&b, "node-a", "10.0.0.9", None).unwrap())
        .await
        .unwrap();
    let after = store.get("Node", "default", "node-a").await.unwrap();
    assert_eq!(
        after.status["address"], "10.0.0.9",
        "status updated on re-register"
    );
    assert_eq!(
        after.spec["unschedulable"], true,
        "cordon preserved across re-register"
    );
}

#[tokio::test]
async fn remote_store_watch_streams_changes() {
    use futures::StreamExt;
    let base = start_server().await;
    let store: Arc<dyn Store> = Arc::new(RemoteStore::new(&base));
    let mut w = store.watch("App");

    let s2 = store.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let _ = s2.create(app("watched", 1)).await;
    });

    let evt = tokio::time::timeout(Duration::from_secs(3), w.next()).await;
    assert!(matches!(evt, Ok(Some(_))), "watch delivered a change event");
}
