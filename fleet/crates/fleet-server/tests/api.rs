// SPDX-License-Identifier: MIT

//! Integration tests for the apiserver: spin up `serve`/`serve_with` on a free port
//! in a background runtime and drive it over real HTTP. Covers the router, handlers,
//! error paths, watch, metrics, and the auth/RBAC middleware end to end.

use fleet_api::{MemoryStore, Store};
use fleet_server::{serve, serve_with, AuthConfig};
use std::sync::Arc;
use std::time::Duration;

/// Bind :0 to claim a free port, then release it for the server to reuse.
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Start a server on a background thread+runtime; return its base URL once healthy.
fn spawn<F, Fut>(port: u16, make: F) -> String
where
    F: FnOnce(String) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    let addr = format!("127.0.0.1:{port}");
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(make(addr));
    });
    let base = format!("http://127.0.0.1:{port}");
    for _ in 0..200 {
        if ureq::get(&format!("{base}/healthz")).call().is_ok() {
            return base;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("server never came up on {base}");
}

fn open_server() -> String {
    let port = free_port();
    spawn(port, |addr| async move {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        serve(&addr, store).await.unwrap();
    })
}

fn app_manifest(name: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "App",
        "metadata": { "name": name },
        "spec": { "image": "web:1", "replicas": 2 }
    })
}

#[test]
fn dashboard_index_serves_html() {
    let base = open_server();
    let html = ureq::get(&base).call().unwrap().into_string().unwrap();
    assert!(html.contains('<'), "dashboard returns markup");
    assert!(html.to_lowercase().contains("fleet") || html.to_lowercase().contains("html"));
}

#[test]
fn healthz_and_metrics_and_kinds() {
    let base = open_server();
    assert_eq!(
        ureq::get(&format!("{base}/healthz"))
            .call()
            .unwrap()
            .into_string()
            .unwrap(),
        "ok"
    );

    let m = ureq::get(&format!("{base}/metrics"))
        .call()
        .unwrap()
        .into_string()
        .unwrap();
    assert!(m.contains("fleet_apps"), "metrics expose gauges");
    assert!(
        m.contains("fleet_http_requests_total"),
        "and request counters"
    );

    let kinds: serde_json::Value = ureq::get(&format!("{base}/api/v1/kinds"))
        .call()
        .unwrap()
        .into_json()
        .unwrap();
    let plurals: Vec<&str> = kinds
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|k| k["plural"].as_str())
        .collect();
    assert!(plurals.contains(&"apps") && plurals.contains(&"networkpolicies"));
}

#[test]
fn crud_lifecycle_over_http() {
    let base = open_server();
    let apps = format!("{base}/api/v1/apps");

    // create
    let created: serde_json::Value = ureq::post(&apps)
        .send_json(app_manifest("web"))
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(created["metadata"]["name"], "web");

    // duplicate create -> 409
    let dup = ureq::post(&apps).send_json(app_manifest("web"));
    assert!(
        matches!(dup, Err(ureq::Error::Status(409, _))),
        "duplicate create conflicts"
    );

    // get
    let got: serde_json::Value = ureq::get(&format!("{base}/api/v1/apps/default/web"))
        .call()
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(got["spec"]["replicas"], 2);

    // list
    let list: serde_json::Value = ureq::get(&apps).call().unwrap().into_json().unwrap();
    assert_eq!(list["items"].as_array().unwrap().len(), 1);

    // update (put)
    let mut updated = got.clone();
    updated["spec"]["replicas"] = serde_json::json!(5);
    ureq::put(&format!("{base}/api/v1/apps/default/web"))
        .send_json(&updated)
        .unwrap();
    let after: serde_json::Value = ureq::get(&format!("{base}/api/v1/apps/default/web"))
        .call()
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(after["spec"]["replicas"], 5);

    // delete
    ureq::delete(&format!("{base}/api/v1/apps/default/web"))
        .call()
        .unwrap();
    let gone = ureq::get(&format!("{base}/api/v1/apps/default/web")).call();
    assert!(
        matches!(gone, Err(ureq::Error::Status(404, _))),
        "deleted -> 404"
    );
}

#[test]
fn unknown_kind_and_missing_object_error() {
    let base = open_server();
    let bad = ureq::get(&format!("{base}/api/v1/bogus")).call();
    assert!(
        matches!(bad, Err(ureq::Error::Status(404, _))),
        "unknown kind -> 404"
    );
    let missing = ureq::get(&format!("{base}/api/v1/apps/default/nope")).call();
    assert!(matches!(missing, Err(ureq::Error::Status(404, _))));
}

#[test]
fn watch_streams_a_change() {
    let base = open_server();
    // create one, then open a watch and post another; the stream should carry data.
    ureq::post(&format!("{base}/api/v1/apps"))
        .send_json(app_manifest("a"))
        .unwrap();
    let reader = ureq::get(&format!("{base}/api/v1/apps?watch=true"))
        .timeout(Duration::from_secs(2))
        .call()
        .unwrap()
        .into_reader();
    std::thread::spawn({
        let base = base.clone();
        move || {
            std::thread::sleep(Duration::from_millis(150));
            let _ = ureq::post(&format!("{base}/api/v1/apps")).send_json(app_manifest("b"));
        }
    });
    use std::io::Read;
    let mut buf = [0u8; 256];
    let mut r = reader;
    let n = r.read(&mut buf).unwrap_or(0);
    let s = String::from_utf8_lossy(&buf[..n]);
    assert!(
        s.contains("data") || s.contains("\"kind\""),
        "watch emitted an event: {s:?}"
    );
}

#[test]
fn auth_rbac_matrix() {
    let port = free_port();
    let base = spawn(port, |addr| async move {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let auth = AuthConfig::new(["admin-tok".to_string()], ["view-tok".to_string()]);
        serve_with(&addr, store, None, Some(auth), None, Default::default())
            .await
            .unwrap();
    });
    let apps = format!("{base}/api/v1/apps");

    // no token -> 401
    assert!(matches!(
        ureq::get(&apps).call(),
        Err(ureq::Error::Status(401, _))
    ));
    // viewer can GET
    assert!(ureq::get(&apps)
        .set("Authorization", "Bearer view-tok")
        .call()
        .is_ok());
    // viewer cannot POST -> 403
    let vpost = ureq::post(&apps)
        .set("Authorization", "Bearer view-tok")
        .send_json(app_manifest("x"));
    assert!(matches!(vpost, Err(ureq::Error::Status(403, _))));
    // admin can POST
    assert!(ureq::post(&apps)
        .set("Authorization", "Bearer admin-tok")
        .send_json(app_manifest("y"))
        .is_ok());
    // /healthz stays open (no token)
    assert!(ureq::get(&format!("{base}/healthz")).call().is_ok());
}
