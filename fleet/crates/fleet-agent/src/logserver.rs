//! A tiny per-node endpoint serving a sandbox's output (`/logs/:name`) and running a
//! command inside it (`/exec/:name`) — the node-local half of `fleet logs` / `fleet exec`.
//!
//! **Clients never call this directly.** They go through the apiserver, which
//! authenticates the caller and proxies here; this port exists only so the control plane
//! can reach a node's sandboxes. It cannot bind loopback (the CP is usually on another
//! machine), so it is reachable on the network and `/exec` runs arbitrary commands inside
//! a sandbox — an unauthenticated port here would be remote code execution for anyone on
//! the LAN.
//!
//! A real (networked) node is served over TLS, verified against the cluster CA. Every
//! request but `/healthz`+`/metrics` additionally requires the caller's Common Name to be
//! exactly [`fleet_server::tls::CP_CLIENT_CN`] — the control plane's own identity, not
//! merely "signed by our CA" (every node's own certificate is also CA-signed, so accepting
//! any of those would let one node reach another's `/exec`). Client certs are optional at
//! the TLS handshake itself (see [`fleet_server::tls::serve_tls_on`]) precisely so
//! `/healthz`+`/metrics` stay reachable by a plain scraper with no certificate at all — the
//! real gate is [`require_cp_identity`], which sees every connection's identity (or lack
//! of one) and enforces it per-route. There is no shared-secret fallback: a node without a
//! certificate cannot serve this endpoint at all, and its agent process refuses to start
//! (see `fleet`'s `Cmd::Agent`) rather than opening an unauthenticated port on the network.
//!
//! The one exception is `tls: None` for the **single-machine, in-process dev agent**
//! (`fleet server --agent`) — the same OS process as the control plane it's "reporting
//! to", reachable only on loopback, with no network hop and therefore no trust boundary
//! for per-node identity to protect.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use fleet_server::peercert::PeerIdentity;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Clone)]
struct LogState {
    dsbx_root: PathBuf,
    node: String,
    sandbox_count: Arc<AtomicU64>,
}

/// This node's certificate material — required to serve `/logs`+`/exec` at all outside
/// the loopback-only in-process dev agent (see the module docs).
pub struct NodeTls {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub ca: PathBuf,
}

fn valid_name(name: &str) -> bool {
    !name.contains('/') && !name.contains("..") && !name.is_empty()
}

/// The address the node endpoint binds to. Bind scope is a security boundary, not a mere
/// default: without TLS there is no `require_cp_identity` gate, so `/exec` runs arbitrary
/// commands unauthenticated and must never be reachable off-box — hence loopback. The mTLS
/// path may bind all interfaces because the control plane reaches it from another host and
/// every route is gated by the client-certificate identity.
fn bind_addr(authenticated: bool) -> &'static str {
    if authenticated {
        "0.0.0.0:0"
    } else {
        "127.0.0.1:0"
    }
}

/// Require the connection's verified client-certificate identity to be exactly the control
/// plane's own (see the module docs). Client certificates are *optional at the TLS
/// handshake* (`serve_tls_on` builds the listener that way, so `/healthz`+`/metrics` stay
/// reachable by a plain scraper), so `PeerIdentity` may legitimately be absent — a missing
/// or non-matching identity on a guarded route is a refusal, never an unwrap.
async fn require_cp_identity(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = req.uri().path();
    if path == "/healthz" || path == "/metrics" {
        return next.run(req).await;
    }
    match req.extensions().get::<PeerIdentity>() {
        Some(PeerIdentity(cn)) if cn == fleet_server::tls::CP_CLIENT_CN => next.run(req).await,
        _ => (StatusCode::UNAUTHORIZED, "unauthorized").into_response(),
    }
}

/// Start the agent's endpoint on an ephemeral port; returns the bound port.
///
/// `tls: None` is only for the loopback-only in-process dev agent (see the module docs) —
/// every other caller must pass `Some`, or this endpoint would be reachable on the network
/// with no authentication at all.
pub async fn serve_logs(
    dsbx_root: PathBuf,
    node: String,
    sandbox_count: Arc<AtomicU64>,
    tls: Option<NodeTls>,
) -> std::io::Result<u16> {
    let mut app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/metrics", get(metrics))
        .route("/logs/:name", get(read_log))
        .route("/exec/:name", post(exec))
        .with_state(LogState {
            dsbx_root,
            node,
            sandbox_count,
        });

    if tls.is_some() {
        app = app.layer(axum::middleware::from_fn(require_cp_identity));
    } else {
        tracing::warn!(
            "node endpoint is UNAUTHENTICATED (no certificate), bound to loopback only — \
             safe only for the in-process dev agent"
        );
    }

    let listener = std::net::TcpListener::bind(bind_addr(tls.is_some()))?;
    let port = listener.local_addr()?.port();
    match tls {
        Some(t) => {
            tracing::info!("node endpoint listening (mTLS, control-plane-only)");
            tokio::spawn(async move {
                if let Err(e) =
                    fleet_server::tls::serve_tls_on(listener, app, &t.cert, &t.key, &t.ca).await
                {
                    tracing::error!("node TLS endpoint failed: {e:#}");
                }
            });
        }
        None => {
            listener.set_nonblocking(true)?;
            let listener = tokio::net::TcpListener::from_std(listener)?;
            tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
        }
    }
    Ok(port)
}

/// Per-node Prometheus metrics (scrape each node directly for node-level detail).
async fn metrics(State(st): State<LogState>) -> ([(&'static str, &'static str); 1], String) {
    let c = st.sandbox_count.load(Ordering::Relaxed);
    let body = format!(
        "# HELP fleet_node_sandboxes Sandboxes running on this node\n# TYPE fleet_node_sandboxes gauge\nfleet_node_sandboxes{{node=\"{}\"}} {c}\n",
        st.node
    );
    ([("content-type", "text/plain; version=0.0.4")], body)
}

async fn read_log(
    State(st): State<LogState>,
    Path(name): Path<String>,
) -> Result<String, (StatusCode, String)> {
    if !valid_name(&name) {
        return Err((StatusCode::BAD_REQUEST, "bad name".into()));
    }
    let path = st.dsbx_root.join(&name).join("stdout.log");
    std::fs::read_to_string(&path)
        .map_err(|_| (StatusCode::NOT_FOUND, format!("no logs for {name}")))
}

/// Run a command inside a sandbox via `dsbx exec` and return its output.
async fn exec(
    Path(name): Path<String>,
    Json(cmd): Json<Vec<String>>,
) -> Result<String, (StatusCode, String)> {
    if !valid_name(&name) || cmd.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "bad request".into()));
    }
    tokio::task::spawn_blocking(move || {
        let out = std::process::Command::new(keg::runtime::locate_dsbx())
            .arg("exec")
            .arg(&name)
            .args(&cmd)
            .output()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
        s.push_str(&String::from_utf8_lossy(&out.stderr));
        Ok(s)
    })
    .await
    .unwrap_or_else(|e| Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unauthenticated_endpoint_binds_loopback_only() {
        // The security-critical property: with no TLS (so no require_cp_identity gate), the
        // unauthenticated /exec must never listen on a routable interface.
        assert_eq!(bind_addr(false), "127.0.0.1:0");
        assert!(bind_addr(false).starts_with("127.0.0.1"));
        // With mTLS the control plane dials from another host, so all-interfaces is fine.
        assert_eq!(bind_addr(true), "0.0.0.0:0");
    }

    #[test]
    fn valid_name_rejects_traversal_and_separators() {
        for ok in ["web-0", "app.replica-3", "x"] {
            assert!(valid_name(ok), "{ok} should be valid");
        }
        for bad in ["", "..", "../etc/passwd", "a/b", "foo/..", "x/../y"] {
            assert!(!valid_name(bad), "{bad:?} must be rejected");
        }
    }
}
