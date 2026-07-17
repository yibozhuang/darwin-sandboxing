//! A tiny per-node endpoint serving a sandbox's output (`/logs/:name`) and running a
//! command inside it (`/exec/:name`) — the node-local half of `fleet logs` / `fleet exec`.
//!
//! **Clients never call this directly.** They go through the apiserver, which
//! authenticates the caller and proxies here; this port exists only so the control plane
//! can reach a node's sandboxes. It cannot bind loopback (the CP is usually on another
//! machine), so it is reachable on the network and therefore **requires a bearer token** —
//! `/exec` runs arbitrary commands inside a sandbox, so an unauthenticated port here would
//! be remote code execution for anyone on the LAN.
//!
//! The shared secret is the cluster's **node token**: agents hold it to authenticate to
//! the CP, and the CP holds it (`--node-token`) to authenticate here. `/healthz` and
//! `/metrics` stay open (no payloads, and scrapers need them).
//!
//! Residual risk, deliberately accepted for now: every agent shares one node token, so a
//! compromised node could call another node's `/exec`. That is far narrower than the LAN,
//! and closing it fully needs per-node identities (mTLS client certs) — tracked in the
//! roadmap.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Clone)]
struct LogState {
    dsbx_root: PathBuf,
    node: String,
    sandbox_count: Arc<AtomicU64>,
}

fn valid_name(name: &str) -> bool {
    !name.contains('/') && !name.contains("..") && !name.is_empty()
}

/// Compare two secrets without leaking their contents through timing.
fn secret_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Require `Authorization: Bearer <token>` on everything except `/healthz` + `/metrics`.
async fn require_token(
    State(expected): State<Arc<String>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = req.uri().path();
    if path == "/healthz" || path == "/metrics" {
        return next.run(req).await;
    }
    let presented = req
        .headers()
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or_default();
    if secret_eq(presented, &expected) {
        next.run(req).await
    } else {
        (StatusCode::UNAUTHORIZED, "unauthorized").into_response()
    }
}

/// Start the agent's endpoint on an ephemeral port; returns the bound port.
///
/// `token` is the cluster node token every request must present (see the module docs). It
/// is `Option` only so single-machine dev without auth still works: `None` leaves the port
/// open, which is safe only when nothing but localhost can reach it. A real (multi-node)
/// cluster always passes `Some`.
pub async fn serve_logs(
    dsbx_root: PathBuf,
    node: String,
    sandbox_count: Arc<AtomicU64>,
    token: Option<String>,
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
    match token {
        Some(t) => {
            app = app.layer(axum::middleware::from_fn_with_state(
                Arc::new(t),
                require_token,
            ));
        }
        None => tracing::warn!(
            "node endpoint is UNAUTHENTICATED (no cluster token) — safe only if nothing \
             but this machine can reach it"
        ),
    }
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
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
