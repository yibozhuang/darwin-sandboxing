// SPDX-License-Identifier: MIT

//! Validates every manifest in fleet/examples/ parses into well-formed objects, so the
//! documented examples can't rot. Also applies them against an in-process server to
//! confirm they're accepted end to end.

use fleet::client::{parse_manifests, Client};
use fleet_api::{MemoryStore, Store};
use std::sync::Arc;
use std::time::Duration;

fn examples_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples")
}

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
            // the crd controller registers kinds from applied ResourceDefinitions
            tokio::spawn(fleet_server::crd::run(
                store.clone(),
                Duration::from_millis(50),
            ));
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
fn every_example_parses_and_applies() {
    let base = spawn_server();
    let client = Client::new(&base);

    let dir = examples_dir();
    // Each example is its own folder (NN-name/NN-name.yaml, plus a few extra manifests),
    // so collect .yaml from the top level AND one level of subdirectories.
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    let is_manifest =
        |p: &std::path::Path| p.extension().is_some_and(|x| x == "yaml" || x == "yml");
    for e in std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .flatten()
    {
        let p = e.path();
        if is_manifest(&p) {
            files.push(p);
        } else if p.is_dir() {
            for e2 in std::fs::read_dir(&p).into_iter().flatten().flatten() {
                if is_manifest(&e2.path()) {
                    files.push(e2.path());
                }
            }
        }
    }
    files.sort();
    assert!(
        !files.is_empty(),
        "no example manifests found under {}",
        dir.display()
    );

    let mut total = 0;
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap();
        let objs = parse_manifests(&text).unwrap_or_else(|e| panic!("parse {}: {e}", f.display()));
        assert!(!objs.is_empty(), "{} yielded no objects", f.display());
        for obj in objs {
            assert!(
                !obj.kind.is_empty(),
                "{}: an object has no kind",
                f.display()
            );
            assert!(
                !obj.metadata.name.is_empty(),
                "{}: an object has no name",
                f.display()
            );
            let new_plural = (obj.kind == "ResourceDefinition")
                .then(|| {
                    obj.spec
                        .get("plural")
                        .and_then(|v| v.as_str())
                        .map(String::from)
                })
                .flatten();
            // the apiserver accepts it (a ResourceDefinition registers its kind first)
            client
                .apply(obj)
                .unwrap_or_else(|e| panic!("apply from {}: {e}", f.display()));
            if let Some(plural) = new_plural {
                assert!(
                    client.await_kind(&plural),
                    "server registered kind for {plural}"
                );
            }
            total += 1;
        }
    }
    assert!(
        total >= 9,
        "expected examples across all use cases, applied {total}"
    );
}
