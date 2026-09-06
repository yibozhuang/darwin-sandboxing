// SPDX-License-Identifier: MIT

//! Per-node identity, the whole way through: a node asks the real control plane for a
//! certificate, gets one, and is then held to acting as itself.
//!
//! Everything here is real — a real HTTPS control plane, real CSR signing, a real mTLS
//! handshake, real authorization. The properties under test are the reason the feature
//! exists, so none of them are asserted against a mock.

// ureq's Error enum is large; returning it from these test closures is fine.
#![allow(clippy::result_large_err)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fleet-ni-{tag}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A control plane with a CA key (so it can sign), join-ticket minting, and optional
/// client auth. A node authenticates purely by the certificate it is issued — there is no
/// node token — while token-only clients (an admin, the CLI) keep working.
async fn control_plane(pki: &Path, admin_tok: &str) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let (addr, url) = (
        format!("127.0.0.1:{port}"),
        format!("https://localhost:{port}"),
    );

    let store: Arc<dyn fleet_api::Store> = Arc::new(fleet_api::MemoryStore::new());
    let auth = fleet_server::AuthConfig::new([admin_tok.to_string()], []);
    let extra = fleet_server::csr::router(fleet_server::csr::SignerState {
        ca_pem: pki.join("ca.pem"),
        ca_key_pem: pki.join("ca-key.pem"),
        store: store.clone(),
    })
    .merge(fleet_server::jointicket::router(store.clone()));
    let tls = fleet_server::TlsOpts {
        cert: pki.join("server.pem"),
        key: pki.join("server-key.pem"),
        client_ca: Some(pki.join("ca.pem")),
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
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    url
}

/// A node's HTTP client: pinned CA, its token, and (once issued) its own certificate.
fn node_client(ca: &str, tok: &str, ident: Option<(&str, &str)>) -> ureq::Agent {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut ca.as_bytes()).flatten() {
        roots.add(c).unwrap();
    }
    let b = rustls::ClientConfig::builder().with_root_certificates(roots);
    let cfg = match ident {
        Some((cert, key)) => {
            let certs: Vec<_> = rustls_pemfile::certs(&mut cert.as_bytes())
                .flatten()
                .collect();
            let k = rustls_pemfile::private_key(&mut key.as_bytes())
                .unwrap()
                .unwrap();
            b.with_client_auth_cert(certs, k).unwrap()
        }
        None => b.with_no_client_auth(),
    };
    let t = tok.to_string();
    ureq::AgentBuilder::new()
        .tls_config(Arc::new(cfg))
        .middleware(move |req: ureq::Request, next: ureq::MiddlewareNext| {
            next.handle(req.set("Authorization", &format!("Bearer {t}")))
        })
        .build()
}

fn code(r: Result<ureq::Response, ureq::Error>) -> u16 {
    match r {
        Ok(r) => r.status(),
        Err(ureq::Error::Status(c, _)) => c,
        Err(e) => panic!("transport: {e}"),
    }
}

/// Mint a join ticket the way an operator does: an authenticated HTTP call against the
/// real control plane, as `admin_tok`.
fn mint_ticket(url: &str, ca: &str, admin_tok: &str, node: &str) -> String {
    let http = node_client(ca, admin_tok, None);
    let resp: fleet_server::jointicket::MintResponse = http
        .post(&format!("{url}/api/v1/join-tickets"))
        .send_json(serde_json::json!({ "node": node }))
        .unwrap()
        .into_json()
        .unwrap();
    resp.ticket
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_gets_its_own_identity_and_is_held_to_it() {
    let pki = tmp("pki");
    fleet_server::tls::gen_certs(&pki, &["localhost".into()]).unwrap();
    let ca = std::fs::read_to_string(pki.join("ca.pem")).unwrap();
    let url = control_plane(&pki, "flt_admin_x_secret").await;

    // ---- 1. An operator mints bravo a join ticket, and bravo uses it to ask for its own
    //         certificate — the ticket is the only credential a first join has.
    let ticket = mint_ticket(&url, &ca, "flt_admin_x_secret", "bravo.local");
    let etc = tmp("etc");
    let etc_s = etc.to_string_lossy().to_string();
    let (u, c, e, t) = (url.clone(), ca.clone(), etc_s.clone(), ticket.clone());
    let issued = tokio::task::spawn_blocking(move || {
        let http = node_client(&c, "flt_node_x_shared", None);
        fleet::nodecert::request_and_store(&http, &u, "bravo.local", &e, Some(&t))
    })
    .await
    .unwrap();
    assert!(issued.is_ok(), "the CP must issue a node cert: {issued:?}");

    let cert = std::fs::read_to_string(fleet::nodecert::cert_path(&etc_s)).unwrap();
    let key = std::fs::read_to_string(fleet::nodecert::key_path(&etc_s)).unwrap();

    // The private key stayed here and is not world-readable.
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(fleet::nodecert::key_path(&etc_s))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "the node's private key must be 0600");
    // It's a real, fresh identity.
    assert!(
        !fleet::nodecert::needs_renewal(&cert),
        "a new cert is fresh"
    );

    // The ticket is single-use: trying to redeem it again must fail even with a fresh CSR.
    let (u, c, t) = (url.clone(), ca.clone(), ticket);
    let (csr2, _) = fleet::nodecert::make_csr("bravo.local").unwrap();
    let reuse = tokio::task::spawn_blocking(move || {
        code(
            node_client(&c, "flt_node_x_shared", None)
                .post(&format!("{u}/api/v1/csr"))
                .send_json(serde_json::json!({"node":"bravo.local","csr_pem":csr2,"ticket":t})),
        )
    })
    .await
    .unwrap();
    assert_eq!(reuse, 403, "a redeemed join ticket must not work twice");

    // ---- 2. Using its certificate, bravo may write its own Node...
    let node_obj = r#"{"kind":"Node","metadata":{"name":"bravo.local"},"spec":{},"status":{}}"#;
    let (u, c, ct, k) = (url.clone(), ca.clone(), cert.clone(), key.clone());
    let own = tokio::task::spawn_blocking(move || {
        let http = node_client(&c, "flt_node_x_shared", Some((&ct, &k)));
        code(
            http.post(&format!("{u}/api/v1/nodes"))
                .set("content-type", "application/json")
                .send_string(node_obj),
        )
    })
    .await
    .unwrap();
    assert_eq!(own, 201, "a node must be able to register itself");

    let (u, c, ct, k) = (url.clone(), ca.clone(), cert.clone(), key.clone());
    let own_put = tokio::task::spawn_blocking(move || {
        let http = node_client(&c, "flt_node_x_shared", Some((&ct, &k)));
        code(
            http.put(&format!("{u}/api/v1/nodes/default/bravo.local"))
                .set("content-type", "application/json")
                .send_string(node_obj),
        )
    })
    .await
    .unwrap();
    assert_eq!(own_put, 200, "a node must be able to report its own status");

    // ---- 3. ...but NOT another node's. This is the property the feature exists for:
    //         with only a shared token this was indistinguishable from the real thing.
    let other = r#"{"kind":"Node","metadata":{"name":"charlie.local"},"spec":{},"status":{}}"#;
    let (u, c, ct, k) = (url.clone(), ca.clone(), cert.clone(), key.clone());
    let impersonate = tokio::task::spawn_blocking(move || {
        let http = node_client(&c, "flt_node_x_shared", Some((&ct, &k)));
        code(
            http.put(&format!("{u}/api/v1/nodes/default/charlie.local"))
                .set("content-type", "application/json")
                .send_string(other),
        )
    })
    .await
    .unwrap();
    assert_eq!(
        impersonate, 403,
        "a node holding a valid token AND a valid cert must still not write another node"
    );

    // ---- 4. Reads stay cluster-wide — an agent needs the whole picture to reconcile.
    let (u, c, ct, k) = (url.clone(), ca.clone(), cert.clone(), key.clone());
    let read = tokio::task::spawn_blocking(move || {
        let http = node_client(&c, "flt_node_x_shared", Some((&ct, &k)));
        code(http.get(&format!("{u}/api/v1/apps")).call())
    })
    .await
    .unwrap();
    assert_eq!(read, 200);

    let _ = std::fs::remove_dir_all(&pki);
    let _ = std::fs::remove_dir_all(&etc);
}

/// A first join needs a valid, node-specific join ticket — nothing else opens `/api/v1/csr`.
/// No ticket, or a ticket minted for a different node, gets no certificate.
#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_requires_a_valid_join_ticket() {
    let pki = tmp("pki-notick");
    fleet_server::tls::gen_certs(&pki, &["localhost".into()]).unwrap();
    let ca = std::fs::read_to_string(pki.join("ca.pem")).unwrap();
    let url = control_plane(&pki, "flt_admin_x_secret").await;

    let (csr, _) = fleet::nodecert::make_csr("bravo.local").unwrap();

    // No ticket field at all.
    let (u, c, csr1) = (url.clone(), ca.clone(), csr.clone());
    let no_ticket = tokio::task::spawn_blocking(move || {
        code(
            node_client(&c, "flt_node_x_shared", None)
                .post(&format!("{u}/api/v1/csr"))
                .send_json(serde_json::json!({"node":"bravo.local","csr_pem":csr1})),
        )
    })
    .await
    .unwrap();
    assert_eq!(
        no_ticket, 403,
        "a first join with no ticket must be refused"
    );

    // A ticket for a *different* node doesn't transfer.
    let ticket_for_someone_else = mint_ticket(&url, &ca, "flt_admin_x_secret", "charlie.local");
    let (u, c, t) = (url.clone(), ca.clone(), ticket_for_someone_else);
    let wrong_node = tokio::task::spawn_blocking(move || {
        code(
            node_client(&c, "flt_node_x_shared", None)
                .post(&format!("{u}/api/v1/csr"))
                .send_json(serde_json::json!({"node":"bravo.local","csr_pem":csr,"ticket":t})),
        )
    })
    .await
    .unwrap();
    assert_eq!(
        wrong_node, 403,
        "a ticket minted for a different node must not work"
    );

    let _ = std::fs::remove_dir_all(&pki);
}

/// Minting a join ticket is an admin action — a node, authenticated by its own
/// certificate, must not be able to mint one for itself or anyone else.
#[tokio::test(flavor = "multi_thread")]
async fn minting_a_join_ticket_requires_admin() {
    let pki = tmp("pki-mint-rbac");
    fleet_server::tls::gen_certs(&pki, &["localhost".into()]).unwrap();
    let ca = std::fs::read_to_string(pki.join("ca.pem")).unwrap();
    let ca_key = std::fs::read_to_string(pki.join("ca-key.pem")).unwrap();
    let url = control_plane(&pki, "flt_admin_x_secret").await;

    // bravo holds a real node certificate — its whole credential.
    let (csr, key) = fleet::nodecert::make_csr("bravo.local").unwrap();
    let cert = fleet_server::tls::sign_node_csr(&ca, &ca_key, &csr, "bravo.local").unwrap();
    let (u, c, ct, k) = (url.clone(), ca.clone(), cert.clone(), key.clone());
    let as_node = tokio::task::spawn_blocking(move || {
        code(
            node_client(&c, "", Some((&ct, &k)))
                .post(&format!("{u}/api/v1/join-tickets"))
                .send_json(serde_json::json!({"node":"bravo.local"})),
        )
    })
    .await
    .unwrap();
    assert_eq!(
        as_node, 403,
        "a node identity must not be able to mint a join ticket"
    );

    let (u, c) = (url.clone(), ca.clone());
    let as_admin = tokio::task::spawn_blocking(move || {
        code(
            node_client(&c, "flt_admin_x_secret", None)
                .post(&format!("{u}/api/v1/join-tickets"))
                .send_json(serde_json::json!({"node":"bravo.local"})),
        )
    })
    .await
    .unwrap();
    assert_eq!(as_admin, 200, "an admin token must be able to mint one");

    let _ = std::fs::remove_dir_all(&pki);
}

/// The CSR's Common Name is attacker-controlled. Asking to be someone else must produce
/// *your* identity — verified here through the real HTTP endpoint, not just the signer.
#[tokio::test(flavor = "multi_thread")]
async fn asking_to_be_another_node_over_the_api_still_yields_your_own_identity() {
    let pki = tmp("pki2");
    fleet_server::tls::gen_certs(&pki, &["localhost".into()]).unwrap();
    let ca = std::fs::read_to_string(pki.join("ca.pem")).unwrap();
    let url = control_plane(&pki, "flt_admin_x_secret").await;

    // A hand-rolled CSR claiming to be charlie, submitted for bravo with bravo's ticket.
    let (csr, _key) = fleet::nodecert::make_csr("charlie.local").unwrap();
    let ticket = mint_ticket(&url, &ca, "flt_admin_x_secret", "bravo.local");
    let (u, c) = (url.clone(), ca.clone());
    let cert_pem = tokio::task::spawn_blocking(move || {
        let http = node_client(&c, "flt_node_x_shared", None);
        let r: serde_json::Value = http
            .post(&format!("{u}/api/v1/csr"))
            .send_json(
                serde_json::json!({ "node": "bravo.local", "csr_pem": csr, "ticket": ticket }),
            )
            .unwrap()
            .into_json()
            .unwrap();
        r["cert_pem"].as_str().unwrap().to_string()
    })
    .await
    .unwrap();

    let p = rcgen::CertificateParams::from_ca_cert_pem(&cert_pem).unwrap();
    let cn = p
        .distinguished_name
        .get(&rcgen::DnType::CommonName)
        .and_then(|v| match v {
            rcgen::DnValue::Utf8String(s) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_default();
    assert_eq!(
        cn, "bravo.local",
        "the CN in the CSR must be ignored end-to-end, not just in the signer"
    );

    let _ = std::fs::remove_dir_all(&pki);
}

/// A node that already holds a certificate is renewing — and may renew only *itself*.
///
/// This is the escalation the feature would otherwise create: once bravo has a valid
/// certificate it is authenticated, and an authenticated caller asking for a certificate
/// named `charlie` would be handed charlie's identity. The requested name lives in the
/// request body, which the auth middleware cannot see, so this is enforced in the handler
/// — and therefore worth asserting over the wire. Renewal needs no ticket at all: the mTLS
/// certificate already presented is the proof.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_with_a_certificate_can_renew_itself_but_not_become_another_node() {
    let pki = tmp("pki3");
    fleet_server::tls::gen_certs(&pki, &["localhost".into()]).unwrap();
    let ca = std::fs::read_to_string(pki.join("ca.pem")).unwrap();
    let ca_key = std::fs::read_to_string(pki.join("ca-key.pem")).unwrap();
    let url = control_plane(&pki, "flt_admin_x_secret").await;

    // bravo already has an identity.
    let (csr, key) = fleet::nodecert::make_csr("bravo.local").unwrap();
    let cert = fleet_server::tls::sign_node_csr(&ca, &ca_key, &csr, "bravo.local").unwrap();

    // Renewing itself: allowed, and it comes back as itself.
    let (u, c, ct, k) = (url.clone(), ca.clone(), cert.clone(), key.clone());
    let (renew_csr, _) = fleet::nodecert::make_csr("bravo.local").unwrap();
    let renewed = tokio::task::spawn_blocking(move || {
        let http = node_client(&c, "flt_node_x_shared", Some((&ct, &k)));
        http.post(&format!("{u}/api/v1/csr"))
            .send_json(serde_json::json!({"node":"bravo.local","csr_pem":renew_csr}))
            .map(|r| r.status())
            .map_err(|e| e.to_string())
    })
    .await
    .unwrap();
    assert_eq!(
        renewed,
        Ok(200),
        "a node must be able to renew its own identity"
    );

    // Asking to become charlie: refused, despite a perfectly valid cert + token.
    let (u, c, ct, k) = (url.clone(), ca.clone(), cert.clone(), key.clone());
    let (evil_csr, _) = fleet::nodecert::make_csr("charlie.local").unwrap();
    let escalate = tokio::task::spawn_blocking(move || {
        let http = node_client(&c, "flt_node_x_shared", Some((&ct, &k)));
        code(
            http.post(&format!("{u}/api/v1/csr"))
                .send_json(serde_json::json!({"node":"charlie.local","csr_pem":evil_csr})),
        )
    })
    .await
    .unwrap();
    assert_eq!(
        escalate, 403,
        "an identified node must not be issued another node's identity"
    );

    let _ = std::fs::remove_dir_all(&pki);
}

/// Sign a certificate for `node` that is already `age_days` old — i.e. one that a real
/// agent would meet partway through its life. `sign_node_csr` always mints a full-life
/// certificate, so aging one is the only way to reach the renewal decision without
/// waiting 45 days.
fn aged_cert(ca_pem: &str, ca_key_pem: &str, node: &str, age_days: i64) -> (String, String) {
    let ca_key = rcgen::KeyPair::from_pem(ca_key_pem).unwrap();
    let ca = rcgen::CertificateParams::from_ca_cert_pem(ca_pem)
        .unwrap()
        .self_signed(&ca_key)
        .unwrap();

    let key = rcgen::KeyPair::generate().unwrap();
    let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name
        .push(rcgen::DnType::CommonName, node.to_string());
    p.is_ca = rcgen::IsCa::NoCa;
    p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let now = time::OffsetDateTime::now_utc();
    p.not_before = now - time::Duration::days(age_days);
    p.not_after = p.not_before + time::Duration::days(fleet_server::tls::NODE_CERT_DAYS);
    (
        p.signed_by(&key, &ca, &ca_key).unwrap().pem(),
        key.serialize_pem(),
    )
}

fn cn_of(cert_pem: &str) -> String {
    rcgen::CertificateParams::from_ca_cert_pem(cert_pem)
        .unwrap()
        .distinguished_name
        .get(&rcgen::DnType::CommonName)
        .and_then(|v| match v {
            rcgen::DnValue::Utf8String(s) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

/// **Renewal actually happens.** Everything else about per-node identity is worthless if
/// nothing replaces the certificate before it expires: a credential that outlives its
/// window is a bearer token with extra steps, and one that expires unreplaced is a node
/// locked out of its own cluster.
///
/// So this drives the real renewal path — the same function the agent's loop calls —
/// against a real control plane over a real mTLS handshake, and checks both edges: a
/// fresh certificate is left alone, an aged one is replaced. No ticket involved anywhere
/// here — renewal authenticates by the certificate already held.
#[tokio::test(flavor = "multi_thread")]
async fn an_aged_certificate_is_renewed_and_a_fresh_one_is_left_alone() {
    let pki = tmp("pki4");
    fleet_server::tls::gen_certs(&pki, &["localhost".into()]).unwrap();
    let ca = std::fs::read_to_string(pki.join("ca.pem")).unwrap();
    let ca_key = std::fs::read_to_string(pki.join("ca-key.pem")).unwrap();
    let url = control_plane(&pki, "flt_admin_x_secret").await;

    let etc = tmp("etc4");
    let etc_s = etc.to_string_lossy().to_string();

    // The agent's client, rebuilt per attempt from whatever is on disk — which is the
    // point: after a renewal it must pick the new certificate up.
    let (mk_ca, mk_etc) = (ca.clone(), etc_s.clone());
    let mk: fleet::nodecert::MakeAgent = Arc::new(move || {
        let cert = std::fs::read_to_string(fleet::nodecert::cert_path(&mk_etc)).unwrap_or_default();
        let key = std::fs::read_to_string(fleet::nodecert::key_path(&mk_etc)).unwrap_or_default();
        node_client(&mk_ca, "flt_node_x_shared", Some((&cert, &key)))
    });

    // ---- 1. A certificate one day past half-life: due, and replaced.
    let (old, old_key) = aged_cert(
        &ca,
        &ca_key,
        "bravo.local",
        fleet_server::tls::RENEW_AFTER_DAYS + 1,
    );
    std::fs::write(fleet::nodecert::cert_path(&etc_s), &old).unwrap();
    std::fs::write(fleet::nodecert::key_path(&etc_s), &old_key).unwrap();
    assert!(
        fleet::nodecert::needs_renewal(&old),
        "a cert past half-life must be due for renewal"
    );

    let out = fleet::nodecert::renew_once(&mk, &url, "bravo.local", &etc_s).await;
    assert!(
        matches!(out, fleet::nodecert::Renewal::Renewed),
        "renewal must succeed against a live CP, got {out:?}"
    );

    // The certificate on disk is a *different*, fresh one — still naming this node.
    let now = std::fs::read_to_string(fleet::nodecert::cert_path(&etc_s)).unwrap();
    assert_ne!(now, old, "the aged certificate must have been replaced");
    assert_eq!(
        cn_of(&now),
        "bravo.local",
        "renewal must preserve this node's identity, not invent another"
    );
    assert!(
        !fleet::nodecert::needs_renewal(&now),
        "the replacement must be fresh, or the agent would renew in a hot loop"
    );

    // The new private key must be as protected as the first one — renewal is a place a
    // 0644 key could quietly appear.
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(fleet::nodecert::key_path(&etc_s))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "the renewed private key must be 0600");

    // ...and the renewed pair actually works: it is a usable identity, not just a file.
    let (u, c, ct, k) = (
        url.clone(),
        ca.clone(),
        now.clone(),
        std::fs::read_to_string(fleet::nodecert::key_path(&etc_s)).unwrap(),
    );
    let after = tokio::task::spawn_blocking(move || {
        code(
            node_client(&c, "flt_node_x_shared", Some((&ct, &k)))
                .post(&format!("{u}/api/v1/nodes"))
                .set("content-type", "application/json")
                .send_string(
                    r#"{"kind":"Node","metadata":{"name":"bravo.local"},"spec":{},"status":{}}"#,
                ),
        )
    })
    .await
    .unwrap();
    assert_eq!(
        after, 201,
        "the renewed certificate must authenticate as this node"
    );

    // ---- 2. The other edge: a fresh certificate is left completely alone. Renewing on
    //         every tick would mean the agent exits every 6 hours, forever.
    let out = fleet::nodecert::renew_once(&mk, &url, "bravo.local", &etc_s).await;
    assert!(
        matches!(out, fleet::nodecert::Renewal::NotDue),
        "a fresh cert must not be renewed, got {out:?}"
    );
    assert_eq!(
        std::fs::read_to_string(fleet::nodecert::cert_path(&etc_s)).unwrap(),
        now,
        "a not-due check must not touch the certificate"
    );

    let _ = std::fs::remove_dir_all(&pki);
    let _ = std::fs::remove_dir_all(&etc);
}

/// A control plane that is down must not take the node with it. There is ~45 days of
/// slack by design, so the only correct response to a failed attempt is to report it and
/// try again — never to discard the certificate we still hold.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_renewal_keeps_the_existing_certificate() {
    let pki = tmp("pki5");
    fleet_server::tls::gen_certs(&pki, &["localhost".into()]).unwrap();
    let ca = std::fs::read_to_string(pki.join("ca.pem")).unwrap();
    let ca_key = std::fs::read_to_string(pki.join("ca-key.pem")).unwrap();

    let etc = tmp("etc5");
    let etc_s = etc.to_string_lossy().to_string();
    let (old, old_key) = aged_cert(
        &ca,
        &ca_key,
        "bravo.local",
        fleet_server::tls::RENEW_AFTER_DAYS + 1,
    );
    std::fs::write(fleet::nodecert::cert_path(&etc_s), &old).unwrap();
    std::fs::write(fleet::nodecert::key_path(&etc_s), &old_key).unwrap();

    // A port with nothing behind it: the control plane is unreachable.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let dead = format!("https://localhost:{port}");

    let (mk_ca, mk_etc) = (ca.clone(), etc_s.clone());
    let mk: fleet::nodecert::MakeAgent = Arc::new(move || {
        let cert = std::fs::read_to_string(fleet::nodecert::cert_path(&mk_etc)).unwrap_or_default();
        let key = std::fs::read_to_string(fleet::nodecert::key_path(&mk_etc)).unwrap_or_default();
        node_client(&mk_ca, "flt_node_x_shared", Some((&cert, &key)))
    });

    let out = fleet::nodecert::renew_once(&mk, &dead, "bravo.local", &etc_s).await;
    assert!(
        matches!(out, fleet::nodecert::Renewal::Failed(_)),
        "an unreachable CP must report failure, got {out:?}"
    );
    // The old certificate is still valid for ~44 days. Losing it here would turn a
    // temporary outage into a permanently locked-out node.
    assert_eq!(
        std::fs::read_to_string(fleet::nodecert::cert_path(&etc_s)).unwrap(),
        old,
        "a failed renewal must leave the working certificate in place"
    );
    assert_eq!(
        std::fs::read_to_string(fleet::nodecert::key_path(&etc_s)).unwrap(),
        old_key,
        "a failed renewal must leave the matching key in place"
    );

    let _ = std::fs::remove_dir_all(&pki);
    let _ = std::fs::remove_dir_all(&etc);
}
