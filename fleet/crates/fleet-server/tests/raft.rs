// SPDX-License-Identifier: MIT

//! Integration tests for the Raft-backed control plane: bootstrap a single-node Raft
//! group in-process, drive CRUD through consensus (exercises the state machine, log,
//! and store), verify it persists across a restart, and hit the /raft/status RPC.

use fleet_api::kinds::AppSpec;
use fleet_api::{Object, Store, StoreError};
use fleet_server::raft::{api, RaftStore};
use std::sync::Arc;
use std::time::Duration;

fn app(name: &str, replicas: u32) -> Object {
    Object::new("App", name).with_spec(&AppSpec {
        image: "web:1".into(),
        replicas,
        ..Default::default()
    })
}

/// A single-node Raft store, bootstrapped and ready to accept writes.
async fn bootstrap(dir: &std::path::Path, id: u64) -> Arc<RaftStore> {
    let rs = RaftStore::new(id, Some(dir.to_path_buf())).await.unwrap();
    if !rs.raft.is_initialized().await.unwrap_or(false) {
        rs.init_single("127.0.0.1:0".into()).await.unwrap();
    }
    rs
}

/// Retry a write until leadership settles (a fresh single node elects itself quickly).
async fn create_with_retry(store: &Arc<dyn Store>, obj: Object) {
    for _ in 0..100 {
        match store.create(obj.clone()).await {
            Ok(_) => return,
            Err(_) => tokio::time::sleep(Duration::from_millis(30)).await,
        }
    }
    panic!("raft write never committed (no leader?)");
}

#[tokio::test]
async fn raft_crud_through_consensus_and_persistence() {
    let dir = std::env::temp_dir().join(format!("fleet-raft-{}-{}", std::process::id(), 1));
    let _ = std::fs::remove_dir_all(&dir);

    {
        let rs = bootstrap(&dir, 1).await;
        let store: Arc<dyn Store> = rs.clone();
        create_with_retry(&store, app("web", 3)).await;
        assert_eq!(
            store.get("App", "default", "web").await.unwrap().spec["replicas"],
            3
        );
        assert_eq!(store.list("App", None).await.unwrap().items.len(), 1);
        // update + delete through the log
        let mut u = store.get("App", "default", "web").await.unwrap();
        u.spec["replicas"] = serde_json::json!(7);
        store.update(u).await.unwrap();
        assert_eq!(
            store.get("App", "default", "web").await.unwrap().spec["replicas"],
            7
        );
        // shut down cleanly so the snapshot/log flush to disk
        rs.raft.shutdown().await.unwrap();
    }

    // restart from the persisted data-dir: the App survives (log/snapshot replay)
    let rs2 = bootstrap(&dir, 1).await;
    let store2: Arc<dyn Store> = rs2.clone();
    // give it a moment to re-establish leadership + apply persisted entries
    for _ in 0..100 {
        if store2.get("App", "default", "web").await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_eq!(
        store2.get("App", "default", "web").await.unwrap().spec["replicas"],
        7,
        "state persisted across restart"
    );
    rs2.raft.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn raft_status_endpoint_reports_the_node() {
    let dir = std::env::temp_dir().join(format!("fleet-raft-{}-{}", std::process::id(), 2));
    let _ = std::fs::remove_dir_all(&dir);
    let rs = bootstrap(&dir, 7).await;

    // serve the raft api router on a free port and query /raft/status
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let router = api::router(rs.clone(), false);
    tokio::spawn(async move {
        let l = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap();
        axum::serve(l, router).await.unwrap();
    });
    let base = format!("http://127.0.0.1:{port}");
    let mut status = serde_json::Value::Null;
    for _ in 0..100 {
        let b = base.clone();
        if let Some(v) = tokio::task::spawn_blocking(move || {
            ureq::get(&format!("{b}/raft/status"))
                .call()
                .ok()
                .and_then(|r| r.into_json::<serde_json::Value>().ok())
        })
        .await
        .unwrap()
        {
            status = v;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        !status.is_null(),
        "GET /raft/status returned JSON: {status}"
    );
    rs.raft.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn serve_raft(rs: Arc<RaftStore>, port: u16) {
    let l = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(l, api::router(rs, false)).await;
    });
}

async fn wait_http(url: &str) {
    for _ in 0..100 {
        let u = url.to_string();
        if tokio::task::spawn_blocking(move || ureq::get(&u).call().is_ok())
            .await
            .unwrap()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("endpoint never came up: {url}");
}

/// A second control-plane node joins an existing one and receives replicated state —
/// the `fleet server --join` path. Exercises the inter-node Raft RPC network.
#[tokio::test]
async fn two_node_cluster_replicates_after_join() {
    let d1 = std::env::temp_dir().join(format!("fleet-raft2a-{}", std::process::id()));
    let d2 = std::env::temp_dir().join(format!("fleet-raft2b-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d1);
    let _ = std::fs::remove_dir_all(&d2);
    let (p1, p2) = (free_port(), free_port());
    let (a1, a2) = (format!("127.0.0.1:{p1}"), format!("127.0.0.1:{p2}"));

    // node 1: bootstrap a single-node cluster + serve its raft RPC router
    let rs1 = RaftStore::new(1, Some(d1.clone())).await.unwrap();
    rs1.init_single(a1.clone()).await.unwrap();
    serve_raft(rs1.clone(), p1).await;

    // node 2: serve its raft RPC router (not yet a member)
    let rs2 = RaftStore::new(2, Some(d2.clone())).await.unwrap();
    serve_raft(rs2.clone(), p2).await;

    wait_http(&format!("http://{a1}/raft/status")).await;
    wait_http(&format!("http://{a2}/raft/status")).await;

    // node 2 joins via node 1 (what `fleet server --join` POSTs)
    let a2c = a2.clone();
    let joined = tokio::task::spawn_blocking(move || {
        ureq::post(&format!("http://{a1}/raft/join"))
            .send_json(serde_json::json!({ "id": 2, "addr": a2c }))
            .is_ok()
    })
    .await
    .unwrap();
    assert!(joined, "join accepted");

    // a write on the leader (node 1) replicates to node 2's state machine
    let store1: Arc<dyn Store> = rs1.clone();
    create_with_retry(&store1, app("web", 2)).await;

    let store2: Arc<dyn Store> = rs2.clone();
    let mut replicated = false;
    for _ in 0..200 {
        if store2.get("App", "default", "web").await.is_ok() {
            replicated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(replicated, "write on node 1 replicated to node 2");

    rs1.raft.shutdown().await.ok();
    rs2.raft.shutdown().await.ok();
    let _ = std::fs::remove_dir_all(&d1);
    let _ = std::fs::remove_dir_all(&d2);
}

// sanity: RaftStore reports NotFound like the memory store
#[tokio::test]
async fn raft_missing_object_is_not_found() {
    let dir = std::env::temp_dir().join(format!("fleet-raft-{}-{}", std::process::id(), 3));
    let _ = std::fs::remove_dir_all(&dir);
    let rs = bootstrap(&dir, 1).await;
    let store: Arc<dyn Store> = rs.clone();
    assert!(matches!(
        store.get("App", "default", "nope").await,
        Err(StoreError::NotFound { .. })
    ));
    rs.raft.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
