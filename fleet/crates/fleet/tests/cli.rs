// SPDX-License-Identifier: MIT

//! Integration tests for the CLI's HTTP client: run a real apiserver in-process and
//! drive `fleet::client::Client` (the code behind `fleet get/apply/scale/...`) against
//! it. Covers fleet/src/client.rs end to end.

use fleet::client::{parse_manifest, Client};
use fleet_api::{MemoryStore, Store};
use std::sync::Arc;
use std::time::Duration;

fn spawn_server() -> String {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addr = format!("127.0.0.1:{port}");
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
            fleet_server::serve(&addr, store).await.unwrap();
        });
    });
    let base = format!("http://127.0.0.1:{port}");
    for _ in 0..200 {
        if ureq::get(&format!("{base}/healthz")).call().is_ok() {
            return base;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("server never came up");
}

#[test]
fn client_full_lifecycle() {
    let base = spawn_server();
    let c = Client::new(&base);

    // apply (create) an App
    let app = parse_manifest("kind: App\nmetadata: {name: web}\nspec: {image: web:1, replicas: 2}")
        .unwrap();
    c.apply(app).unwrap();

    // apply again (update path)
    let app2 =
        parse_manifest("kind: App\nmetadata: {name: web}\nspec: {image: web:2, replicas: 3}")
            .unwrap();
    c.apply(app2).unwrap();

    // get list + one, describe (these print; assert they succeed)
    c.get("apps", None, "default").unwrap();
    c.get("apps", Some("web"), "default").unwrap();
    c.describe("App", "web", "default").unwrap();

    // scale
    c.scale("web", 5, "default").unwrap();

    // node lifecycle: apply a Node, cordon/uncordon it
    let node = parse_manifest(
        "kind: Node\nmetadata: {name: node-a}\nspec: {}\nstatus: {ready: true, sandbox_count: 0}",
    )
    .unwrap();
    c.apply(node).unwrap();
    c.get("nodes", None, "default").unwrap();
    c.cordon("node-a", true, false).unwrap();
    c.cordon("node-a", false, false).unwrap();

    // delete the App, then describing it errors
    c.delete("App", "web", "default").unwrap();
    assert!(
        c.describe("App", "web", "default").is_err(),
        "describe of a deleted App errors"
    );
}

#[test]
fn client_reports_friendly_errors() {
    let base = spawn_server();
    let c = Client::new(&base);
    // unknown kind
    assert!(c.get("bogus", None, "default").is_err());
    // get a missing object
    assert!(c.describe("App", "ghost", "default").is_err());
    // delete a missing object
    assert!(c.delete("App", "ghost", "default").is_err());
}

#[test]
fn parse_manifest_rejects_garbage() {
    assert!(parse_manifest(": : not valid : :").is_err());
    let ok =
        parse_manifest(r#"{"kind":"App","metadata":{"name":"x"},"spec":{"image":"a:1"}}"#).unwrap();
    assert_eq!(ok.metadata.name, "x");
}
