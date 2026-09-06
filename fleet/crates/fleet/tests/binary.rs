// SPDX-License-Identifier: MIT

//! Exercises the `fleet` binary's command dispatch (main.rs) by running it as a
//! subprocess against an in-process apiserver. The client subcommands exit cleanly, so
//! their coverage is collected. The server itself runs in-process (its startup is
//! covered by the fleet-server tests).

use fleet_api::{MemoryStore, Store};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_fleet");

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

/// Run `fleet <args>` against `base`; return (success, stdout).
fn fleet(base: &str, args: &[&str]) -> (bool, String) {
    let out = Command::new(BIN)
        .arg("--server")
        .arg(base)
        .args(args)
        .output()
        .expect("run fleet binary");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn fleet_binary_dispatches_commands() {
    let base = spawn_server();

    // apply from a manifest file
    let dir = std::env::temp_dir().join(format!("fleet-bin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let manifest = dir.join("app.yaml");
    std::fs::write(
        &manifest,
        "kind: App\nmetadata: {name: web}\nspec: {image: web:1, replicas: 2, ports: [8080]}\n",
    )
    .unwrap();
    let (ok, _) = fleet(&base, &["apply", "-f", manifest.to_str().unwrap()]);
    assert!(ok, "apply succeeds");

    // get list + one
    let (ok, out) = fleet(&base, &["get", "apps"]);
    assert!(ok && out.contains("web"), "get apps lists web: {out}");
    let (ok, _) = fleet(&base, &["get", "apps", "web"]);
    assert!(ok);

    // describe + scale
    assert!(fleet(&base, &["describe", "App", "web"]).0);
    assert!(fleet(&base, &["scale", "web", "4"]).0);

    // node + cordon/drain/uncordon
    let nodef = dir.join("node.yaml");
    std::fs::write(
        &nodef,
        "kind: Node\nmetadata: {name: node-a}\nspec: {}\nstatus: {ready: true, sandbox_count: 0}\n",
    )
    .unwrap();
    assert!(fleet(&base, &["apply", "-f", nodef.to_str().unwrap()]).0);
    assert!(fleet(&base, &["cordon", "node-a"]).0);
    assert!(fleet(&base, &["drain", "node-a"]).0);
    assert!(fleet(&base, &["uncordon", "node-a"]).0);
    let (ok, out) = fleet(&base, &["get", "nodes"]);
    assert!(ok && out.contains("node-a"));

    // delete
    assert!(fleet(&base, &["delete", "App", "web"]).0);

    // an error path: unknown kind exits non-zero
    assert!(!fleet(&base, &["get", "bogus"]).0, "unknown kind fails");

    let _ = std::fs::remove_dir_all(&dir);
}
