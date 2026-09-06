// SPDX-License-Identifier: MIT

//! A refused request must come back as a refusal — not as a broken connection.
//!
//! The auth middleware rejects before any handler runs, so the request's body is still in
//! flight. Answering without reading it leaves unread bytes in the socket, and a
//! connection closed with unread data is reset rather than closed cleanly — destroying the
//! response on the way out. The client is then told "transport error" instead of "403",
//! which is both the wrong answer and a far worse one to debug.
//!
//! This is only reachable over TLS and only sometimes (it is a race between our close and
//! the client's read), which is exactly why it is pinned here: it surfaced as a ~1-in-5
//! flake, and a flake is how a real bug asks to be dismissed.

// ureq's Error enum is large; returning it from these test closures is fine.
#![allow(clippy::result_large_err)]

use std::sync::Arc;

/// Enough attempts to make the race show up; it reproduced well below this.
const ATTEMPTS: usize = 80;

#[tokio::test(flavor = "multi_thread")]
async fn a_forbidden_write_over_tls_returns_403_not_a_broken_connection() {
    let pki = std::env::temp_dir().join(format!("fleet-refuse-{}", uuid::Uuid::new_v4()));
    fleet_server::tls::gen_certs(&pki, &["localhost".into()]).unwrap();
    let ca = std::fs::read_to_string(pki.join("ca.pem")).unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let addr = format!("127.0.0.1:{port}");

    let store: Arc<dyn fleet_api::Store> = Arc::new(fleet_api::MemoryStore::new());
    let auth = fleet_server::AuthConfig::new(
        ["flt_admin_x_secret".to_string()],
        ["flt_viewer_x_readonly".to_string()],
    );
    let tls = fleet_server::TlsOpts {
        cert: pki.join("server.pem"),
        key: pki.join("server-key.pem"),
        client_ca: None,
    };
    tokio::spawn(async move {
        let _ = fleet_server::serve_with(
            &addr,
            store,
            None,
            Some(auth),
            Some(tls),
            fleet_server::liveness::Liveness::default(),
        )
        .await;
    });
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    // A viewer trying to write: refused by the middleware, body never reaching a handler.
    // This is a real thing a person does — `fleet apply` with a read-only token.
    let url = format!("https://localhost:{port}");
    let body = r#"{"kind":"App","metadata":{"name":"web"},"spec":{"replicas":1},"status":{}}"#;
    let codes = tokio::task::spawn_blocking(move || {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls_pemfile::certs(&mut ca.as_bytes()).flatten() {
            roots.add(c).unwrap();
        }
        let cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let mut codes = Vec::new();
        for _ in 0..ATTEMPTS {
            // A fresh agent each time, as a fresh CLI invocation would be.
            let agent = ureq::AgentBuilder::new()
                .tls_config(Arc::new(cfg.clone()))
                .build();
            let r = agent
                .post(&format!("{url}/api/v1/apps"))
                .set("Authorization", "Bearer flt_viewer_x_readonly")
                .set("content-type", "application/json")
                .send_string(body);
            codes.push(match r {
                Ok(r) => r.status(),
                Err(ureq::Error::Status(c, _)) => c,
                // The bug this test exists for: the refusal never arrives intact.
                Err(e) => panic!("a refusal must arrive as a status, not a transport error: {e}"),
            });
        }
        codes
    })
    .await
    .expect("the client must not be killed by our refusal");

    assert!(
        codes.iter().all(|c| *c == 403),
        "every refused write must report 403; got {:?}",
        codes.iter().filter(|c| **c != 403).collect::<Vec<_>>()
    );

    let _ = std::fs::remove_dir_all(&pki);
}
