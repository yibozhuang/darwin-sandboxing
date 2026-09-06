// SPDX-License-Identifier: MIT

//! Integration test for the per-node log server: start it, then fetch a sandbox's log
//! and the node metrics over HTTP. Covers fleet-agent/src/logserver.rs.

use std::sync::atomic::AtomicU64;
use std::sync::Arc;

async fn get(url: String) -> Result<String, ()> {
    tokio::task::spawn_blocking(move || {
        ureq::get(&url)
            .call()
            .ok()
            .and_then(|r| r.into_string().ok())
            .ok_or(())
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn serves_sandbox_logs_and_node_metrics() {
    let dir = std::env::temp_dir().join(format!("fleet-logsrv-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("web-0")).unwrap();
    std::fs::write(dir.join("web-0").join("stdout.log"), "hello from web-0\n").unwrap();

    let count = Arc::new(AtomicU64::new(3));
    let port = fleet_agent::serve_logs(dir.clone(), "node-a".into(), count, None, None, None)
        .await
        .unwrap();
    let base = format!("http://127.0.0.1:{port}");

    // healthz
    assert_eq!(get(format!("{base}/healthz")).await.unwrap(), "ok");

    // the sandbox's stdout
    let log = get(format!("{base}/logs/web-0")).await.unwrap();
    assert!(
        log.contains("hello from web-0"),
        "served the sandbox log: {log:?}"
    );

    // node metrics carry the reported sandbox count
    let m = get(format!("{base}/metrics")).await.unwrap();
    assert!(
        m.contains("fleet_node_sandboxes"),
        "node metrics present: {m}"
    );
    assert!(m.contains('3'), "reports the count");

    let _ = std::fs::remove_dir_all(&dir);
}

/// A real node's endpoint is reachable on the network and `/exec` runs arbitrary commands
/// inside a sandbox — so with a certificate, it must be mandatory mTLS, verified against
/// the cluster CA, and only the control plane's own identity may reach it. Without this,
/// any host on the LAN — or any other node in the cluster, each holding its own otherwise
/// valid certificate — could exec into any workload.
#[tokio::test(flavor = "multi_thread")]
async fn requires_the_control_planes_identity_over_mtls_for_logs_and_exec() {
    let dir = std::env::temp_dir().join(format!("fleet-logsrv-mtls-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("web-0")).unwrap();
    std::fs::write(dir.join("web-0").join("stdout.log"), "secret output\n").unwrap();

    let pki = std::env::temp_dir().join(format!("fleet-logsrv-pki-{}", uuid::Uuid::new_v4()));
    fleet_server::tls::gen_certs(&pki, &["localhost".into()]).unwrap();
    let ca = std::fs::read_to_string(pki.join("ca.pem")).unwrap();
    let ca_key = std::fs::read_to_string(pki.join("ca-key.pem")).unwrap();

    // This node's own TLS identity (server side of the listener). Named "localhost" so
    // the SAN matches what the test client actually dials — its Common Name (and this
    // node's `serve_logs` label) is a separate, unrelated "node-a".
    let node_cert = pki.join("node-a-cert.pem");
    let node_key = pki.join("node-a-key.pem");
    {
        let key = rcgen::KeyPair::generate().unwrap();
        let csr = rcgen::CertificateParams::new(vec![])
            .unwrap()
            .serialize_request(&key)
            .unwrap()
            .pem()
            .unwrap();
        let cert = fleet_server::tls::sign_node_csr(&ca, &ca_key, &csr, "localhost").unwrap();
        std::fs::write(&node_cert, cert).unwrap();
        std::fs::write(&node_key, key.serialize_pem()).unwrap();
    }

    let count = Arc::new(AtomicU64::new(1));
    let port = fleet_agent::serve_logs(
        dir.clone(),
        "node-a".into(),
        count,
        Some(fleet_agent::NodeTls {
            cert: node_cert,
            key: node_key,
            ca: pki.join("ca.pem"),
        }),
        None,
        None,
    )
    .await
    .unwrap();
    let base = format!("https://localhost:{port}");

    // A client identity, signed by the real cluster CA, with the given CN.
    let client_for = |cn: &str| -> ureq::Agent {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls_pemfile::certs(&mut ca.as_bytes()).flatten() {
            roots.add(c).unwrap();
        }
        let builder = rustls::ClientConfig::builder().with_root_certificates(roots);
        let key = rcgen::KeyPair::generate().unwrap();
        let csr = rcgen::CertificateParams::new(vec![])
            .unwrap()
            .serialize_request(&key)
            .unwrap()
            .pem()
            .unwrap();
        let cert_pem = fleet_server::tls::sign_node_csr(&ca, &ca_key, &csr, cn).unwrap();
        let certs: Vec<_> = rustls_pemfile::certs(&mut cert_pem.as_bytes())
            .flatten()
            .collect();
        let k = rustls_pemfile::private_key(&mut key.serialize_pem().as_bytes())
            .unwrap()
            .unwrap();
        let cfg = builder.with_client_auth_cert(certs, k).unwrap();
        ureq::AgentBuilder::new().tls_config(Arc::new(cfg)).build()
    };
    let no_client_cert = || -> ureq::Agent {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls_pemfile::certs(&mut ca.as_bytes()).flatten() {
            roots.add(c).unwrap();
        }
        let cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        ureq::AgentBuilder::new().tls_config(Arc::new(cfg)).build()
    };

    // ureq 2.x PANICS on a short read instead of returning an error, and a loaded
    // machine can trigger that mid-response even when the server behaved correctly —
    // which would fail the assertion for reasons unrelated to what's being tested.
    // spawn_blocking turns that panic into a JoinError, so retry it; a real
    // 401-vs-200 difference is stable across attempts, a transport hiccup is not.
    async fn status_of(mk: impl Fn() -> ureq::Agent, url: &str) -> u16 {
        for attempt in 0..5 {
            let (agent, url) = (mk(), url.to_string());
            match tokio::task::spawn_blocking(move || match agent.get(&url).call() {
                Ok(r) => r.status(),
                Err(ureq::Error::Status(c, _)) => c,
                Err(e) => panic!("transport: {e}"),
            })
            .await
            {
                Ok(code) => return code,
                Err(e) if attempt < 4 => eprintln!("retrying after transport panic: {e}"),
                Err(e) => panic!("request kept failing at the transport level: {e}"),
            }
        }
        unreachable!()
    }

    // No client certificate at all: the handshake completes (so /healthz+/metrics stay
    // reachable by a plain scraper below), but the identity check refuses everything else.
    let logs_url = format!("{base}/logs/web-0");
    assert_eq!(
        status_of(no_client_cert, &logs_url).await,
        401,
        "no client cert at all must be refused for a protected route"
    );

    // A cert signed by the real CA, but the wrong identity (some *other* node's own
    // certificate) — the LAN-attacker-with-a-valid-cluster-cert case this exists for.
    assert_eq!(
        status_of(|| client_for("bravo.local"), &logs_url).await,
        401,
        "a certificate that isn't the control plane's must be refused"
    );

    // The exec route is the dangerous one — it must be closed too.
    let exec_url = format!("{base}/exec/web-0");
    let mut exec_code = None;
    for attempt in 0..5 {
        let (agent, url) = (client_for("bravo.local"), exec_url.clone());
        match tokio::task::spawn_blocking(move || match agent.post(&url).send_json(vec!["id"]) {
            Ok(r) => r.status(),
            Err(ureq::Error::Status(c, _)) => c,
            Err(e) => panic!("transport: {e}"),
        })
        .await
        {
            Ok(c) => {
                exec_code = Some(c);
                break;
            }
            Err(e) if attempt < 4 => eprintln!("retrying after transport panic: {e}"),
            Err(e) => panic!("exec request kept failing at the transport level: {e}"),
        }
    }
    assert_eq!(
        exec_code.unwrap(),
        401,
        "an untrusted identity must never exec"
    );

    // The control plane's own identity gets through.
    assert_eq!(
        status_of(|| client_for(fleet_server::tls::CP_CLIENT_CN), &logs_url).await,
        200
    );

    // Health/metrics stay open for scrapers, even without a client cert.
    assert_eq!(
        status_of(no_client_cert, &format!("{base}/healthz")).await,
        200
    );
    assert_eq!(
        status_of(no_client_cert, &format!("{base}/metrics")).await,
        200
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&pki);
}
