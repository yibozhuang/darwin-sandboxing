//! End-to-end tests for the trust bootstrap: a real HTTPS control plane, a real
//! `GET /bootstrap` fetch over an unverified connection, CA pinning, and the RBAC
//! boundary a joined node actually gets.
//!
//! These cover the security claims the homelab install depends on, so they run without
//! root and without touching a real machine.

// ureq's Error enum is large; returning it from these test closures is fine.
#![allow(clippy::result_large_err)]

use fleet_server::token::{Token, TokenRole};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The environment is process-global, so tests that set `FLEET_*` must not run at the
/// same time — hold this for the duration of any such test. It's a tokio mutex because
/// the guard is held across `.await`s (a std guard there can wedge the executor).
static ENV: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fleet-bs-{tag}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Start a TLS apiserver with `/bootstrap` + token auth; returns its base URL.
async fn serve(pki: &Path, ca_pem: &str, node_tok: &str, admin_tok: &str) -> String {
    // Port 0 -> let the OS pick, then hand the real port back.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let addr = format!("127.0.0.1:{port}");
    let url = format!("https://localhost:{port}");

    let store: Arc<dyn fleet_api::Store> = Arc::new(fleet_api::MemoryStore::new());
    let auth = fleet_server::AuthConfig::new([admin_tok.to_string()], [])
        .with_node_token(node_tok.to_string());
    let extra = fleet_server::bootstrap::router(fleet_server::bootstrap::BootstrapInfo {
        ca_pem: ca_pem.to_string(),
        server: url.clone(),
    });
    let tls = fleet_server::TlsOpts {
        cert: pki.join("server.pem"),
        key: pki.join("server-key.pem"),
        client_ca: None,
    };
    tokio::spawn(async move {
        let _ = fleet_server::serve_with(
            &addr,
            store,
            Some(extra),
            Some(auth),
            Some(tls),
            fleet_server::liveness::Liveness::default(),
        )
        .await;
    });
    // Wait for it to accept connections.
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    url
}

#[tokio::test(flavor = "multi_thread")]
async fn bootstrap_pins_the_ca_and_rejects_an_impostor() {
    let pki = tmp("pki");
    fleet_server::tls::gen_certs(&pki, &["localhost".into()]).unwrap();
    let ca_pem = std::fs::read_to_string(pki.join("ca.pem")).unwrap();

    let node = Token::mint(TokenRole::Node, &ca_pem).unwrap();
    let admin = Token::mint(TokenRole::Admin, &ca_pem).unwrap();
    let url = serve(&pki, &ca_pem, &node.to_string(), &admin.to_string()).await;

    // The real bootstrap: fetch the CA over an UNVERIFIED connection (we have no CA yet),
    // then prove it against the fingerprint carried in the token.
    let (fetched_ca, advertised) = fleet::config::fetch_ca(&url, &node).unwrap();
    assert_eq!(fetched_ca.trim(), ca_pem.trim(), "served its real CA");
    assert_eq!(advertised, url, "advertises the address nodes should dial");

    // A token from a DIFFERENT cluster must refuse this control plane. This is the MITM
    // case: an attacker can serve a CA, but not one matching the pin.
    let other = tmp("other");
    fleet_server::tls::gen_certs(&other, &["localhost".into()]).unwrap();
    let foreign = Token::mint(
        TokenRole::Node,
        &std::fs::read_to_string(other.join("ca.pem")).unwrap(),
    )
    .unwrap();
    let err = fleet::config::fetch_ca(&url, &foreign)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("does not pin") || err.contains("mismatch"),
        "must refuse an unpinned CA, got: {err}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn config_fetch_writes_a_usable_config() {
    let _env = ENV.lock().await;
    let pki = tmp("pki2");
    fleet_server::tls::gen_certs(&pki, &["localhost".into()]).unwrap();
    let ca_pem = std::fs::read_to_string(pki.join("ca.pem")).unwrap();
    let node = Token::mint(TokenRole::Node, &ca_pem).unwrap();
    let admin = Token::mint(TokenRole::Admin, &ca_pem).unwrap();
    let url = serve(&pki, &ca_pem, &node.to_string(), &admin.to_string()).await;

    // Point $FLEET_HOME at a scratch dir so the test never touches a real ~/.fleet.
    let home = tmp("home");
    std::env::set_var("FLEET_HOME", &home);

    let cfg = fleet::config::fetch(&url, &admin.to_string()).unwrap();
    assert_eq!(cfg.server, url);
    assert_eq!(cfg.token, admin.to_string());
    // The verified CA landed on disk and the config points at it.
    let ca_file = cfg.ca.clone().unwrap();
    assert_eq!(
        std::fs::read_to_string(&ca_file).unwrap().trim(),
        ca_pem.trim()
    );
    // Re-loading gives the same thing back — this is the "lost my config" recovery path.
    assert_eq!(fleet::config::Config::load().unwrap(), cfg);

    // And the fetched config actually authenticates against the cluster: apply it to the
    // env, build the normal client, and do a real authorized request over verified TLS.
    cfg.apply_to_env();
    let out = tokio::task::spawn_blocking(move || {
        fleet_api::client::build_agent()
            .get(&format!("{url}/api/v1/apps"))
            .call()
            .map(|r| r.status())
    })
    .await
    .unwrap();
    assert_eq!(out.unwrap(), 200, "the fetched config should just work");

    std::env::remove_var("FLEET_HOME");
    std::env::remove_var("FLEET_SERVER");
    std::env::remove_var("FLEET_TOKEN");
    std::env::remove_var("FLEET_CA");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_token_can_run_a_node_but_not_wreck_the_cluster() {
    let _env = ENV.lock().await;
    let pki = tmp("pki3");
    fleet_server::tls::gen_certs(&pki, &["localhost".into()]).unwrap();
    let ca_pem = std::fs::read_to_string(pki.join("ca.pem")).unwrap();
    let node = Token::mint(TokenRole::Node, &ca_pem).unwrap();
    let admin = Token::mint(TokenRole::Admin, &ca_pem).unwrap();
    let url = serve(&pki, &ca_pem, &node.to_string(), &admin.to_string()).await;
    let ca_path = pki.join("ca.pem");

    let call = move |tok: String, method: &'static str, path: String, body: Option<String>| {
        let (url, ca) = (url.clone(), ca_path.clone());
        tokio::task::spawn_blocking(move || {
            std::env::set_var("FLEET_CA", &ca);
            std::env::set_var("FLEET_TOKEN", &tok);
            let a = fleet_api::client::build_agent();
            let r = a.request(method, &format!("{url}{path}"));
            let resp = match body {
                Some(b) => r.set("content-type", "application/json").send_string(&b),
                None => r.call(),
            };
            match resp {
                Ok(r) => r.status(),
                Err(ureq::Error::Status(c, _)) => c,
                Err(e) => panic!("transport error: {e}"),
            }
        })
    };
    let nt = node.to_string();

    // A node registers itself and reports status — it must be able to do its job.
    let reg = r#"{"kind":"Node","metadata":{"name":"mini1"},"spec":{},"status":{}}"#;
    assert_eq!(
        call(nt.clone(), "POST", "/api/v1/nodes".into(), Some(reg.into()))
            .await
            .unwrap(),
        201,
        "a node must be able to register"
    );
    assert_eq!(
        call(nt.clone(), "GET", "/api/v1/apps".into(), None)
            .await
            .unwrap(),
        200,
        "a node must be able to read its work"
    );

    // ...but it must NOT be able to delete workloads or reshape the cluster, so a
    // compromised node can't take the cluster down.
    assert_eq!(
        call(
            nt.clone(),
            "DELETE",
            "/api/v1/nodes/default/mini1".into(),
            None
        )
        .await
        .unwrap(),
        403,
        "a node must not delete"
    );
    let ns = r#"{"kind":"Namespace","metadata":{"name":"evil"},"spec":{},"status":{}}"#;
    assert_eq!(
        call(
            nt.clone(),
            "POST",
            "/api/v1/namespaces".into(),
            Some(ns.into())
        )
        .await
        .unwrap(),
        403,
        "a node must not reshape the cluster"
    );
    // The admin token, by contrast, can.
    assert_eq!(
        call(
            admin.to_string(),
            "DELETE",
            "/api/v1/nodes/default/mini1".into(),
            None
        )
        .await
        .unwrap(),
        200,
        "admin may delete"
    );

    std::env::remove_var("FLEET_CA");
    std::env::remove_var("FLEET_TOKEN");
}
