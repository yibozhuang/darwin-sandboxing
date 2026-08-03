//! `logs` / `exec` as apiserver subresources, proxied to the node running the replica.
//!
//! Clients talk to the apiserver and nothing else. It authenticates the caller with the
//! normal RBAC middleware, resolves the App's placement to a node, and forwards the
//! request to that node's endpoint. Credentials only ever have to reach the control plane.
//!
//! A node's endpoint is reached one of two ways, matching the scheme it advertised at
//! registration (see `fleet-agent`'s logserver docs):
//!
//! * `https://` — a real (networked) node, which always holds its own certificate and
//!   serves mandatory mTLS. This control plane presents *its own* client identity
//!   ([`crate::tls::CP_CLIENT_CN`]) and trusts the node's certificate via the cluster CA —
//!   both configured here from [`ProxyState::client_tls`].
//! * `http://` — the loopback-only in-process dev agent (`fleet server --agent`): the
//!   same OS process as this control plane, with no network hop and so no trust boundary
//!   for mTLS to protect. `node_token` is presented here too, for the token-only auth an
//!   operator may still have configured on that same-machine port.
//!
//! Routes:
//! ```text
//! GET  /api/v1/apps/:ns/:name/logs           -> every replica's output
//! POST /api/v1/apps/:ns/:name/exec  ["sh",…] -> run in one replica (admin only)
//! ```

// This module wraps `ureq`, whose `Error` enum is large; propagating it is intentional.
#![allow(clippy::result_large_err)]

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use fleet_api::{Object, Store};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

/// This control plane's own TLS identity, for dialing a node's mTLS-only endpoint —
/// mirrors the material a node itself gets from `fleet::nodecert`, but the CP's is fixed
/// (`client.pem`/`client-key.pem`, minted once by `gen_certs`) rather than per-identity.
#[derive(Clone)]
pub struct ClientTls {
    pub ca: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Clone)]
pub struct ProxyState {
    pub store: Arc<dyn Store>,
    /// The token this control plane presents to the loopback-only in-process dev agent
    /// (its `--node-token`) — see the module docs.
    pub node_token: Option<String>,
    /// This control plane's own client identity, for a node's mTLS endpoint. `None` when
    /// the CP has no CA key to have been issued one from (e.g. an externally-managed PKI)
    /// — proxying then only reaches nodes still advertising `http://`.
    pub client_tls: Option<ClientTls>,
    /// Node liveness, so trustee enrolment only asks a node that is actually up to
    /// re-wrap. Defaults to an empty tracker, which simply makes every node look down.
    #[allow(clippy::struct_field_names)]
    pub liveness: crate::liveness::Liveness,
}

/// Enroll an operator device as a `Trustee` and re-wrap every Secret for it.
///
/// Lives here rather than beside the other Secret routes because it needs to REACH NODES —
/// the control plane cannot re-wrap anything itself, so enrollment is driven by asking a
/// current holder to do it. Cluster-admin only (enforced by `validate_trustee` on the
/// object write below).
async fn enroll_trustee(
    State(st): State<ProxyState>,
    Path(name): Path<String>,
    tenant: Option<axum::extract::Extension<crate::TenantScoped>>,
    Json(body): Json<serde_json::Value>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    // Defence in depth. The auth layer already refuses a tenant here, but this handler
    // writes the Trustee STRAIGHT TO THE STORE — it never passes through `validate_spec`,
    // so `validate_trustee`'s cluster-admin gate does not protect it. A single change to
    // path parsing upstream would otherwise be enough to hand a tenant every secret in the
    // cluster, so the most consequential write in the API checks for itself.
    if tenant.is_some() {
        return (
            StatusCode::FORBIDDEN,
            "enrolling a trustee is cluster-admin only: a trustee can recover every Secret \
             in every namespace",
        )
            .into_response();
    }
    let Some(pk_b64) = body.get("public_key").and_then(|v| v.as_str()) else {
        return (StatusCode::BAD_REQUEST, "public_key is required").into_response();
    };
    let Some(pk) = fleet_api::envelope::unb64_raw(pk_b64) else {
        return (StatusCode::BAD_REQUEST, "public_key is not base64").into_response();
    };
    if pk.len() != 65 || pk[0] != 0x04 {
        return (
            StatusCode::BAD_REQUEST,
            "public_key must be an uncompressed X9.63 P-256 point",
        )
            .into_response();
    }
    // Re-wrap FIRST, then record the trustee. A Trustee object that exists but holds
    // nothing is worse than no trustee at all: it reads as recovery coverage that isn't
    // there, and you'd discover the gap during a recovery.
    let count = match crate::holder::enroll_trustee(&st, &st.liveness, &name, &pk).await {
        Ok(n) => n,
        Err(e) => return (StatusCode::CONFLICT, format!("{e:#}")).into_response(),
    };
    let mut obj = fleet_api::Object::new("Trustee", &name);
    obj.spec = match serde_json::to_value(fleet_api::kinds::TrusteeSpec {
        public_key: pk_b64.to_string(),
        description: body
            .get("description")
            .and_then(|v| v.as_str())
            .map(String::from),
    }) {
        Ok(v) => v,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    // Replace an existing enrolment of the same name (a re-keyed laptop).
    let _ = st.store.delete("Trustee", "", &name).await;
    match st.store.create(obj).await {
        Ok(_) => Json(serde_json::json!({ "secrets_rewrapped": count })).into_response(),
        Err(e) => (StatusCode::CONFLICT, e.to_string()).into_response(),
    }
}

/// Routes for the logs/exec subresources, to merge into the apiserver.
pub fn router(state: ProxyState) -> Router {
    Router::new()
        .route("/api/v1/apps/:ns/:name/logs", get(logs))
        .route("/api/v1/apps/:ns/:name/exec", post(exec))
        .route("/api/v1/trustees/:name/enroll", post(enroll_trustee))
        .with_state(state)
}

type Err = (StatusCode, String);

/// replica -> node, from the App's status.
async fn placement(st: &ProxyState, ns: &str, name: &str) -> Result<BTreeMap<String, String>, Err> {
    let app: Object = st
        .store
        .get("App", ns, name)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, format!("no App {ns}/{name}: {e}")))?;
    Ok(app
        .status
        .get("placement")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default())
}

/// A node writes its own `status.address`, so it is attacker-controlled input (a compromised
/// node, or — before the `/raft/*` gate — an unauthenticated writer, can set it to anything).
/// The only addresses the control plane will dial are a CA-verified `https://` node endpoint,
/// or a **loopback** `http://` one (the in-process dev agent on this same machine). Any other
/// `http://` — pointing at an arbitrary internal host — is refused: dialing it would both
/// turn the proxy into an SSRF primitive and, via [`agent`], leak the cluster `node_token` in
/// cleartext to a host a node merely *claimed* to be.
/// Matched on the URL's **host**, never on a prefix of the raw string. In an authority,
/// everything before an `@` is userinfo — so `http://127.0.0.1:8080@evil.com/` has the host
/// `evil.com` and merely the *username* `127.0.0.1`. A prefix test reads that as loopback,
/// and then [`agent`] attaches the cluster `node_token` because it believes the peer is
/// local: one compromised node turns its own `status.address` into both an SSRF primitive
/// and cleartext exfiltration of a cluster credential. Userinfo is therefore refused
/// outright rather than parsed — nothing legitimate here carries any.
fn is_loopback_http(addr: &str) -> bool {
    let Some(rest) = addr.strip_prefix("http://") else {
        return false;
    };
    // The authority ends at the first '/', '?' or '#'.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    // Strip a numeric port, leaving the bare host. A ':' followed by anything else is not
    // a port, so the whole authority stands and simply won't match below.
    let host = match authority.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => authority,
    };
    host == "127.0.0.1" || host == "localhost"
}

/// A node's advertised endpoint address, validated to a scheme the control plane will dial.
/// [`node_address`], for the holder controller — same restriction on what the control
/// plane will dial, so a re-wrap can't be pointed at an arbitrary host.
pub async fn node_address_pub(st: &ProxyState, node: &str) -> Result<String, Err> {
    node_address(st, node).await
}

/// [`agent`], for the holder controller.
pub fn agent_pub(st: &ProxyState, addr: &str) -> ureq::Agent {
    agent(st, addr)
}

async fn node_address(st: &ProxyState, node: &str) -> Result<String, Err> {
    let n: Object = st
        .store
        .get("Node", "default", node)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, format!("no Node {node}: {e}")))?;
    let addr = n
        .status
        .get("address")
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                format!("node {node} has not advertised an address yet"),
            )
        })?;
    if !(addr.starts_with("https://") || is_loopback_http(&addr)) {
        return Err((
            StatusCode::BAD_GATEWAY,
            format!(
                "node {node} advertised an unsupported address {addr:?}; the control plane \
                 only proxies to https:// or loopback http:// endpoints"
            ),
        ));
    }
    Ok(addr)
}

/// A client TLS config that trusts the cluster CA and presents this control plane's own
/// client identity — what an `https://` (mTLS-only) node endpoint requires. `None` on any
/// failure to load the material: the caller falls back to an agent with no special TLS
/// config, which simply fails the handshake against an mTLS-only node (a clear transport
/// error) rather than silently talking to the wrong thing.
fn client_tls_config(tls: &ClientTls) -> Option<rustls::ClientConfig> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    for c in crate::tls::load_certs(&tls.ca).ok()? {
        let _ = roots.add(c);
    }
    let certs = crate::tls::load_certs(&tls.cert).ok()?;
    let key = crate::tls::load_key(&tls.key).ok()?;
    rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .ok()
}

/// A ureq agent for calling `addr`. `node_token` is presented **only** to a loopback
/// `http://` peer (the in-process dev agent's token-only auth) — never to a networked node,
/// where it is not needed (mTLS is the auth) and sending it would risk leaking the cluster
/// credential off-box. When `addr` is `https://` and this control plane holds its own client
/// identity, mTLS is configured instead — trusting the node's certificate via the cluster CA
/// and presenting `client_tls` in return. `node_address` has already restricted `addr` to
/// exactly these two shapes.
fn agent(st: &ProxyState, addr: &str) -> ureq::Agent {
    let mut b = ureq::AgentBuilder::new();
    if is_loopback_http(addr) {
        if let Some(t) = &st.node_token {
            let t = t.clone();
            b = b.middleware(move |req: ureq::Request, next: ureq::MiddlewareNext| {
                next.handle(req.set("Authorization", &format!("Bearer {t}")))
            });
        }
    }
    if addr.starts_with("https://") {
        if let Some(cfg) = st.client_tls.as_ref().and_then(client_tls_config) {
            b = b.tls_config(Arc::new(cfg));
        }
    }
    b.build()
}

/// `GET /api/v1/apps/:ns/:name/logs` — each replica's output, concatenated.
async fn logs(
    State(st): State<ProxyState>,
    Path((ns, name)): Path<(String, String)>,
) -> Result<String, Err> {
    let placement = placement(&st, &ns, &name).await?;
    if placement.is_empty() {
        return Ok("(no running replicas)\n".into());
    }
    let mut out = String::new();
    for (replica, node) in placement {
        let addr = match node_address(&st, &node).await {
            Ok(a) => a,
            Err((_, e)) => {
                out.push_str(&format!("[{replica}] ({e})\n"));
                continue;
            }
        };
        let a = agent(&st, &addr);
        let url = format!("{addr}/logs/{replica}");
        let body = tokio::task::spawn_blocking(move || match a.get(&url).call() {
            Ok(r) => r.into_string().unwrap_or_default(),
            Err(e) => format!("(logs unavailable: {e})\n"),
        })
        .await
        .unwrap_or_default();
        for line in body.lines() {
            out.push_str(&format!("[{replica}] {line}\n"));
        }
    }
    Ok(out)
}

/// `POST /api/v1/apps/:ns/:name/exec` — run a command in one replica. The RBAC middleware
/// restricts this to admins (a node token must never reach it — see `decide`).
async fn exec(
    State(st): State<ProxyState>,
    Path((ns, name)): Path<(String, String)>,
    Json(cmd): Json<Vec<String>>,
) -> Result<String, Err> {
    if cmd.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "empty command".into()));
    }
    let placement = placement(&st, &ns, &name).await?;
    let (replica, node) = placement.into_iter().next().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            format!("{name} has no running replicas"),
        )
    })?;
    let addr = node_address(&st, &node).await?;
    let a = agent(&st, &addr);
    let url = format!("{addr}/exec/{replica}");
    tokio::task::spawn_blocking(move || {
        a.post(&url)
            .send_json(&cmd)
            .map_err(|e| (StatusCode::BAD_GATEWAY, format!("exec on {node}: {e}")))?
            .into_string()
            .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))
    })
    .await
    .unwrap_or_else(|e| Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Json, Path, State};
    use fleet_api::MemoryStore;

    fn state(store: Arc<dyn Store>) -> ProxyState {
        ProxyState {
            store,
            node_token: None,
            client_tls: None,
            liveness: crate::liveness::Liveness::default(),
        }
    }

    async fn app_with_placement(store: &Arc<dyn Store>, name: &str, placement: &[(&str, &str)]) {
        let mut a = Object::new("App", name);
        let map: BTreeMap<String, String> = placement
            .iter()
            .map(|(r, n)| (r.to_string(), n.to_string()))
            .collect();
        a.status = serde_json::json!({ "placement": map });
        store.create(a).await.unwrap();
    }

    async fn node_with_address(store: &Arc<dyn Store>, name: &str, address: Option<&str>) {
        let mut n = Object::new("Node", name);
        n.status = match address {
            Some(a) => serde_json::json!({ "address": a }),
            None => serde_json::json!({ "ready": true }),
        };
        store.create(n).await.unwrap();
    }

    #[tokio::test]
    async fn placement_resolves_reads_and_missing_apps() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        app_with_placement(&store, "web", &[("web-0", "node-a"), ("web-1", "node-b")]).await;
        let st = state(store.clone());

        let pl = placement(&st, "default", "web").await.unwrap();
        assert_eq!(pl.get("web-0").map(String::as_str), Some("node-a"));
        assert_eq!(pl.get("web-1").map(String::as_str), Some("node-b"));

        // A missing App is a 404, not a panic.
        let err = placement(&st, "default", "ghost").await.unwrap_err();
        assert_eq!(err.0, StatusCode::NOT_FOUND);

        // An App with no placement yet resolves to an empty map (nothing scheduled).
        let mut bare = Object::new("App", "pending");
        bare.status = serde_json::json!({ "replicas": 1 });
        store.create(bare).await.unwrap();
        assert!(placement(&st, "default", "pending")
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn node_address_reports_missing_node_and_missing_address() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node_with_address(&store, "node-a", Some("https://node-a:9000")).await;
        node_with_address(&store, "node-b", None).await;
        let st = state(store);

        assert_eq!(
            node_address(&st, "node-a").await.unwrap(),
            "https://node-a:9000"
        );
        // Registered but hasn't advertised an address yet -> 503, a distinct, retryable state.
        assert_eq!(
            node_address(&st, "node-b").await.unwrap_err().0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        // Not a node at all -> 404.
        assert_eq!(
            node_address(&st, "ghost").await.unwrap_err().0,
            StatusCode::NOT_FOUND
        );
    }

    /// A URL's authority puts everything before `@` in the **userinfo**, so the host of
    /// `http://127.0.0.1:8080@evil.com/` is `evil.com` — `127.0.0.1` is only the username.
    /// A prefix check on the raw string reads that as loopback and lets it through, and the
    /// control plane then dials the attacker's host *and* attaches the cluster `node_token`,
    /// because that credential is sent to loopback peers.
    ///
    /// A node writes its own `status.address`, so a single compromised node reaches both
    /// SSRF and cleartext exfiltration of a cluster credential.
    #[test]
    fn loopback_check_is_not_fooled_by_userinfo() {
        for spoof in [
            "http://127.0.0.1:8080@evil.com/",
            "http://localhost:1@evil.com/x",
            "http://127.0.0.1@evil.com/",
            "http://localhost@evil.com/",
        ] {
            assert!(
                !is_loopback_http(spoof),
                "{spoof} resolves to evil.com, not loopback"
            );
        }
        // Host-prefix lookalikes must stay refused too.
        for near in [
            "http://127.0.0.1.evil.com/",
            "http://localhost.evil.com/",
            "http://127.0.0.10:80/",
        ] {
            assert!(!is_loopback_http(near), "{near} is not loopback");
        }
        // The genuine shapes still pass, or the dev agent stops working.
        for ok in [
            "http://127.0.0.1",
            "http://localhost",
            "http://127.0.0.1:8080",
            "http://localhost:7070",
            "http://127.0.0.1:8080/logs",
            "http://localhost/logs",
        ] {
            assert!(is_loopback_http(ok), "{ok} must still be dialable");
        }
    }

    #[tokio::test]
    async fn node_address_refuses_a_non_loopback_plaintext_address() {
        // A node that advertises a plaintext address pointing at an arbitrary host must not
        // be dialed: it would be an SSRF primitive and leak the node_token in cleartext.
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node_with_address(&store, "evil", Some("http://169.254.169.254:80")).await;
        node_with_address(&store, "dev", Some("http://127.0.0.1:8080")).await;
        node_with_address(&store, "real", Some("https://real:9000")).await;
        let st = state(store);

        assert_eq!(
            node_address(&st, "evil").await.unwrap_err().0,
            StatusCode::BAD_GATEWAY,
            "a non-loopback http:// address must be refused"
        );
        // The two legitimate shapes still resolve.
        assert_eq!(
            node_address(&st, "dev").await.unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            node_address(&st, "real").await.unwrap(),
            "https://real:9000"
        );
    }

    #[test]
    fn loopback_http_is_recognized_narrowly() {
        assert!(is_loopback_http("http://127.0.0.1:7070"));
        assert!(is_loopback_http("http://127.0.0.1/logs/x"));
        assert!(is_loopback_http("http://localhost:9"));
        assert!(is_loopback_http("http://127.0.0.1"));
        // Not loopback, or not http -> rejected.
        assert!(!is_loopback_http("http://10.0.0.5:80"));
        assert!(!is_loopback_http("http://169.254.169.254")); // link-local metadata
        assert!(!is_loopback_http("http://127.0.0.1.evil.com")); // prefix trick
        assert!(!is_loopback_http("http://localhostx")); // prefix trick
        assert!(!is_loopback_http("https://127.0.0.1")); // https handled separately
    }

    #[test]
    fn client_tls_config_loads_a_real_pki_and_rejects_junk() {
        let dir = std::env::temp_dir().join(format!("proxy-tls-{}", uuid::Uuid::new_v4()));
        crate::tls::gen_certs(&dir, &["localhost".into()]).unwrap();
        let good = ClientTls {
            ca: dir.join("ca.pem"),
            cert: dir.join("client.pem"),
            key: dir.join("client-key.pem"),
        };
        assert!(
            client_tls_config(&good).is_some(),
            "a real cluster PKI must load"
        );

        // Missing files -> None (the caller then simply fails the handshake, loudly).
        let bad = ClientTls {
            ca: dir.join("nope.pem"),
            cert: dir.join("nope.pem"),
            key: dir.join("nope.pem"),
        };
        assert!(client_tls_config(&bad).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_builds_for_both_schemes_and_credentials() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        // No token, plain http: a bare agent.
        let _ = agent(&state(store.clone()), "http://node-a:1");
        // With a node token (the dev-agent path) it still builds.
        let mut st = state(store);
        st.node_token = Some("flt_node_x".into());
        let _ = agent(&st, "http://node-a:1");
        // https with no client_tls configured still builds (it will just fail the mTLS
        // handshake at call time, which is the intended clear failure, not a panic here).
        let _ = agent(&st, "https://node-a:1");
    }

    #[tokio::test]
    async fn logs_handle_no_replicas_and_unreachable_nodes_gracefully() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        // No placement -> a friendly message, not an error.
        let mut idle = Object::new("App", "idle");
        idle.status = serde_json::json!({ "replicas": 0 });
        store.create(idle).await.unwrap();
        let st = state(store.clone());
        let out = logs(State(st.clone()), Path(("default".into(), "idle".into())))
            .await
            .unwrap();
        assert!(out.contains("no running replicas"));

        // Placed on a node with an unreachable address: the replica is labelled and the
        // failure is reported inline rather than failing the whole request.
        app_with_placement(&store, "web", &[("web-0", "node-a")]).await;
        // 127.0.0.1:1 refuses instantly — no network wait.
        node_with_address(&store, "node-a", Some("http://127.0.0.1:1")).await;
        let out = logs(State(st), Path(("default".into(), "web".into())))
            .await
            .unwrap();
        assert!(out.contains("web-0"), "each replica is labelled: {out}");
    }

    #[tokio::test]
    async fn exec_rejects_empty_command_and_no_replicas() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        app_with_placement(&store, "web", &[]).await; // scheduled nowhere
        let st = state(store);

        // Empty command is a client error before any node is contacted.
        let err = exec(
            State(st.clone()),
            Path(("default".into(), "web".into())),
            Json(vec![]),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);

        // A real command but nowhere to run it -> 503.
        let err = exec(
            State(st),
            Path(("default".into(), "web".into())),
            Json(vec!["echo".into()]),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn router_builds() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let _ = router(state(store));
    }
}
