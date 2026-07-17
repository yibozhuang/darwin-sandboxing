//! Per-node identity, end to end over a real TLS connection.
//!
//! The claim under test is the whole point of the feature: a request that arrives with a
//! CA-signed client certificate must carry *that certificate's* identity, so the control
//! plane can authorize "which node is this?" rather than trusting a shared secret. Nothing
//! here is mocked — a real rustls handshake, real certificates issued by the real signing
//! path, and a real HTTP request.

use axum::routing::get;
use axum::Router;
use fleet_server::peercert::PeerIdentity;
use std::path::PathBuf;
use std::sync::Arc;

fn tmp() -> PathBuf {
    let d = std::env::temp_dir().join(format!("fleet-mtls-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Echo back whatever identity the connection proved (or "none").
async fn whoami(id: Option<axum::extract::Extension<PeerIdentity>>) -> String {
    match id {
        Some(axum::extract::Extension(PeerIdentity(cn))) => cn,
        None => "none".to_string(),
    }
}

/// Issue a node certificate the way the control plane does: the node makes its own key,
/// sends a CSR, the CP signs it.
fn issue(ca_pem: &str, ca_key_pem: &str, node: &str) -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let p = rcgen::CertificateParams::new(vec![]).unwrap();
    let csr = p.serialize_request(&key).unwrap().pem().unwrap();
    let cert = fleet_server::tls::sign_node_csr(ca_pem, ca_key_pem, &csr, node).unwrap();
    (cert, key.serialize_pem())
}

fn client(ca_pem: &str, client_pair: Option<(&str, &str)>) -> ureq::Agent {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut ca_pem.as_bytes()).flatten() {
        roots.add(c).unwrap();
    }
    let b = rustls::ClientConfig::builder().with_root_certificates(roots);
    let cfg = match client_pair {
        Some((cert_pem, key_pem)) => {
            let certs: Vec<_> = rustls_pemfile::certs(&mut cert_pem.as_bytes())
                .flatten()
                .collect();
            let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
                .unwrap()
                .unwrap();
            b.with_client_auth_cert(certs, key).unwrap()
        }
        None => b.with_no_client_auth(),
    };
    ureq::AgentBuilder::new().tls_config(Arc::new(cfg)).build()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_certs_identity_reaches_the_handler() {
    let dir = tmp();
    fleet_server::tls::gen_certs(&dir, &["localhost".into()]).unwrap();
    let ca = std::fs::read_to_string(dir.join("ca.pem")).unwrap();
    let ca_key = std::fs::read_to_string(dir.join("ca-key.pem")).unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let addr = format!("127.0.0.1:{port}");
    let url = format!("https://localhost:{port}/whoami");

    let app = Router::new().route("/whoami", get(whoami));
    let (cert, key, ca_path) = (
        dir.join("server.pem"),
        dir.join("server-key.pem"),
        dir.join("ca.pem"),
    );
    tokio::spawn(async move {
        let _ = fleet_server::tls::serve_tls(&addr, app, &cert, &key, Some(&ca_path)).await;
    });
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    // 1. A node presenting its certificate is identified as *that* node.
    let (bravo_cert, bravo_key) = issue(&ca, &ca_key, "bravo.local");
    let (u, c, k) = (url.clone(), bravo_cert.clone(), bravo_key.clone());
    let who = tokio::task::spawn_blocking(move || {
        client(&ca, Some((&c, &k)))
            .get(&u)
            .call()
            .unwrap()
            .into_string()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        who, "bravo.local",
        "the handler must see the identity the certificate proved"
    );

    // 2. A different node gets its own identity — not bravo's.
    let ca2 = std::fs::read_to_string(dir.join("ca.pem")).unwrap();
    let (s1_cert, s1_key) = issue(&ca2, &ca_key, "charlie.local");
    let (u, c, k, cca) = (url.clone(), s1_cert, s1_key, ca2.clone());
    let who = tokio::task::spawn_blocking(move || {
        client(&cca, Some((&c, &k)))
            .get(&u)
            .call()
            .unwrap()
            .into_string()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(who, "charlie.local");

    // 3. A token-only client (no certificate) must still be served — mandatory mTLS would
    //    lock out the CLI — but it proves no identity.
    let (u, cca) = (url.clone(), ca2.clone());
    let who = tokio::task::spawn_blocking(move || {
        client(&cca, None)
            .get(&u)
            .call()
            .unwrap()
            .into_string()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        who, "none",
        "no certificate must mean no identity, not an error"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A certificate from a *different* CA must not produce an identity — it must not connect
/// at all. Otherwise anyone could mint `CN=bravo` with their own CA and be believed.
#[tokio::test(flavor = "multi_thread")]
async fn a_foreign_ca_cannot_forge_an_identity() {
    let dir = tmp();
    fleet_server::tls::gen_certs(&dir, &["localhost".into()]).unwrap();
    let ca = std::fs::read_to_string(dir.join("ca.pem")).unwrap();

    // An attacker's own CA, minting a cert that claims to be a legitimate node.
    let evil = tmp();
    fleet_server::tls::gen_certs(&evil, &[]).unwrap();
    let evil_ca = std::fs::read_to_string(evil.join("ca.pem")).unwrap();
    let evil_key = std::fs::read_to_string(evil.join("ca-key.pem")).unwrap();
    let (forged, forged_key) = issue(&evil_ca, &evil_key, "bravo.local");

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let addr = format!("127.0.0.1:{port}");
    let url = format!("https://localhost:{port}/whoami");

    let app = Router::new().route("/whoami", get(whoami));
    let (cert, key, ca_path) = (
        dir.join("server.pem"),
        dir.join("server-key.pem"),
        dir.join("ca.pem"),
    );
    tokio::spawn(async move {
        let _ = fleet_server::tls::serve_tls(&addr, app, &cert, &key, Some(&ca_path)).await;
    });
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    let res = tokio::task::spawn_blocking(move || {
        client(&ca, Some((&forged, &forged_key)))
            .get(&url)
            .call()
            .map(|r| r.into_string().unwrap_or_default())
            .map_err(|e| e.to_string())
    })
    .await
    .unwrap();
    // rustls rejects the chain during the handshake, so this never reaches a handler.
    assert!(
        res.is_err(),
        "a cert from an untrusted CA must be refused, got: {res:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&evil);
}
