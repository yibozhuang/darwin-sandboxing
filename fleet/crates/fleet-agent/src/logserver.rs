//! A tiny per-node log endpoint. Agents are REST *clients* of the control plane,
//! so to expose a sandbox's output (`fleet logs`) each agent also serves this small
//! HTTP endpoint and advertises its address on its Node. The CLI resolves an App's
//! placement -> nodes -> agent addresses and fetches each replica's log directly.

use axum::extract::{Path, State};
use axum::http::StatusCode;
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

/// Start the agent's local server on an ephemeral port; returns the bound port.
/// Serves `/logs/:name` (the sandbox's dsbx stdout) and `/exec/:name` (run a
/// command inside it). dsbx writes stdout to `<dsbx_root>/<name>/stdout.log`.
pub async fn serve_logs(
    dsbx_root: PathBuf,
    node: String,
    sandbox_count: Arc<AtomicU64>,
) -> std::io::Result<u16> {
    let app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/metrics", get(metrics))
        .route("/logs/:name", get(read_log))
        .route("/exec/:name", post(exec))
        .with_state(LogState {
            dsbx_root,
            node,
            sandbox_count,
        });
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
