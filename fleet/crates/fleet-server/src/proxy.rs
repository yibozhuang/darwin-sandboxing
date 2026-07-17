//! `logs` / `exec` as apiserver subresources, proxied to the node running the replica.
//!
//! Clients talk to the apiserver and nothing else. It authenticates the caller with the
//! normal RBAC middleware, resolves the App's placement to a node, and forwards the
//! request to that node's endpoint using the cluster **node token** — the shared secret
//! agents already authenticate with. That keeps the node's port closed to everyone else
//! (`/exec` runs arbitrary commands inside a sandbox), and means credentials only ever
//! have to reach the control plane.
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
use std::sync::Arc;

#[derive(Clone)]
pub struct ProxyState {
    pub store: Arc<dyn Store>,
    /// The token this control plane presents to node endpoints (its `--node-token`).
    pub node_token: Option<String>,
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

/// A ureq agent that presents the cluster node token to node endpoints.
fn agent(st: &ProxyState) -> ureq::Agent {
    match &st.node_token {
        Some(t) => {
            let t = t.clone();
            ureq::AgentBuilder::new()
                .middleware(move |req: ureq::Request, next: ureq::MiddlewareNext| {
                    next.handle(req.set("Authorization", &format!("Bearer {t}")))
                })
                .build()
        }
        None => ureq::agent(),
    }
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
        let a = agent(&st);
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
    let a = agent(&st);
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
