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
}

/// Routes for the logs/exec subresources, to merge into the apiserver.
pub fn router(state: ProxyState) -> Router {
    Router::new()
        .route("/api/v1/apps/:ns/:name/logs", get(logs))
        .route("/api/v1/apps/:ns/:name/exec", post(exec))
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

/// A node's advertised endpoint address.
async fn node_address(st: &ProxyState, node: &str) -> Result<String, Err> {
    let n: Object = st
        .store
        .get("Node", "default", node)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, format!("no Node {node}: {e}")))?;
    n.status
        .get("address")
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                format!("node {node} has not advertised an address yet"),
            )
        })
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

/// A ureq agent for calling `addr`. Always presents `node_token` if set (harmless noise to
/// an mTLS listener, which ignores headers it doesn't check); when `addr` is `https://` and
/// this control plane holds its own client identity, also configures mTLS — trusting the
/// node's certificate via the cluster CA and presenting `client_tls` in return.
fn agent(st: &ProxyState, addr: &str) -> ureq::Agent {
    let mut b = ureq::AgentBuilder::new();
    if let Some(t) = &st.node_token {
        let t = t.clone();
        b = b.middleware(move |req: ureq::Request, next: ureq::MiddlewareNext| {
            next.handle(req.set("Authorization", &format!("Bearer {t}")))
        });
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
