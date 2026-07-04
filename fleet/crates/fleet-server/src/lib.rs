//! fleet-server — the control-plane apiserver.
//!
//! P0 is the generic REST surface over the [`Store`]: CRUD + watch (SSE) for every
//! kind, plus a discovery endpoint. Because it dispatches on the kind's *plural*
//! and stores the generic [`Object`] envelope, adding a kind (built-in or custom)
//! needs no new route. gRPC (agents), the scheduler, controllers, and Raft land in
//! later phases behind this same store seam.

pub mod crd;
pub mod dns;
pub mod events;
pub mod liveness;
pub mod metrics;
pub mod openapi;
pub mod namespace;
pub mod network;
pub mod placement;
pub mod raft;
pub mod scheduler;
pub mod service;
pub mod subnet;
pub mod tls;
pub mod ui;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, Sse};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use fleet_api::{registry, resolve, Object, Store, StoreError};
use serde::Deserialize;
use std::convert::Infallible;
use std::sync::Arc;
use tokio_stream::StreamExt;

#[derive(Clone)]
pub struct ApiState {
    pub store: Arc<dyn Store>,
    pub liveness: liveness::Liveness,
}

/// Build the apiserver router over a store backend (fresh liveness tracker).
pub fn router(store: Arc<dyn Store>) -> Router {
    router_with(store, liveness::Liveness::default())
}

/// Build the router sharing an existing liveness tracker, so the scheduler and the
/// `/heartbeat` handler observe the same node liveness.
pub fn router_with(store: Arc<dyn Store>, liveness: liveness::Liveness) -> Router {
    Router::new()
        .route("/", get(crate::ui::index))
        .route("/healthz", get(|| async { "ok" }))
        .route("/metrics", get(metrics))
        .route("/heartbeat", axum::routing::post(heartbeat))
        .route("/api/v1/kinds", get(list_kinds))
        .route("/api/v1/:plural", get(list_or_watch).post(create))
        .route(
            "/api/v1/:plural/:namespace/:name",
            get(get_one).put(update).delete(delete_one),
        )
        .layer(axum::middleware::from_fn(crate::metrics::observe))
        .with_state(ApiState { store, liveness })
}

#[derive(Deserialize)]
struct Heartbeat {
    node: String,
    #[serde(default)]
    sandbox_count: u64,
    /// sandbox name -> overlay IP (so the service controller can build endpoints).
    #[serde(default)]
    sandbox_ips: std::collections::BTreeMap<String, String>,
    /// replicas passing their health check (endpoints/status gate on this).
    #[serde(default)]
    ready: std::collections::BTreeSet<String>,
}

/// Record a node heartbeat in memory (never the durable store).
async fn heartbeat(State(st): State<ApiState>, Json(hb): Json<Heartbeat>) -> impl IntoResponse {
    st.liveness.record(&hb.node, hb.sandbox_count, hb.sandbox_ips, hb.ready);
    StatusCode::OK
}

/// Serve the apiserver on `addr` until the process exits.
pub async fn serve(addr: &str, store: Arc<dyn Store>) -> anyhow::Result<()> {
    serve_with(addr, store, None, None, None, liveness::Liveness::default()).await
}

/// TLS material for the apiserver. `client_ca` present => mutual TLS required.
pub struct TlsOpts {
    pub cert: std::path::PathBuf,
    pub key: std::path::PathBuf,
    pub client_ca: Option<std::path::PathBuf>,
}

/// A token's access level. Admin may mutate; Viewer is read-only (GET).
#[derive(Clone, Copy, PartialEq)]
pub enum Role {
    Admin,
    Viewer,
}

/// API access control: bearer token -> role. Empty means no auth (open).
#[derive(Clone, Default)]
pub struct AuthConfig {
    tokens: std::collections::HashMap<String, Role>,
}

impl AuthConfig {
    pub fn new(admin: impl IntoIterator<Item = String>, viewer: impl IntoIterator<Item = String>) -> Self {
        let mut tokens = std::collections::HashMap::new();
        for t in admin {
            tokens.insert(t, Role::Admin);
        }
        for t in viewer {
            tokens.entry(t).or_insert(Role::Viewer);
        }
        AuthConfig { tokens }
    }
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Pure authorization decision for a request (path, is-GET, bearer token). Open
    /// paths always allow; otherwise the token's role decides (Viewer = GET only).
    fn decide(&self, path: &str, is_get: bool, token: Option<&str>) -> AuthOutcome {
        if is_open_path(path) {
            return AuthOutcome::Allow;
        }
        match token.and_then(|t| self.tokens.get(t).copied()) {
            None => AuthOutcome::Unauthorized,
            Some(Role::Admin) => AuthOutcome::Allow,
            Some(Role::Viewer) if is_get => AuthOutcome::Allow,
            Some(Role::Viewer) => AuthOutcome::Forbidden,
        }
    }
}

#[derive(Debug, PartialEq)]
enum AuthOutcome {
    Allow,
    Unauthorized,
    Forbidden,
}

/// Paths served without auth (health, metrics, UI, inter-node Raft RPCs).
fn is_open_path(path: &str) -> bool {
    path == "/" || path == "/healthz" || path == "/metrics" || path.starts_with("/raft/")
}

/// Serve the apiserver, optionally merging an extra router (e.g. the Raft RPC
/// endpoints in multi-node mode). When `token` is set, `/api/v1/*` requires a
/// matching `Authorization: Bearer <token>` (the dashboard, `/healthz`, and inter-
/// node `/raft/*` stay open; inter-node mTLS is tracked separately).
pub async fn serve_with(
    addr: &str,
    store: Arc<dyn Store>,
    extra: Option<Router>,
    auth_cfg: Option<AuthConfig>,
    tls: Option<TlsOpts>,
    liveness: liveness::Liveness,
) -> anyhow::Result<()> {
    let mut app = router_with(store, liveness);
    if let Some(r) = extra {
        app = app.merge(r);
    }
    if let Some(cfg) = auth_cfg.filter(|c| !c.is_empty()) {
        let n = cfg.tokens.len();
        app = app.layer(axum::middleware::from_fn_with_state(Arc::new(cfg), auth));
        tracing::info!(tokens = n, "API token auth + RBAC enabled");
    }
    if let Some(t) = tls {
        return crate::tls::serve_tls(addr, app, &t.cert, &t.key, t.client_ca.as_deref()).await;
    }
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "fleet apiserver listening");
    axum::serve(listener, app).await?;
    Ok(())
}

/// Enforce token auth + RBAC on `/api/v1/*`; leaves the dashboard, health, and Raft
/// RPCs open. A Viewer token may only read (GET); mutations require Admin.
async fn auth(
    State(cfg): State<Arc<AuthConfig>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let is_get = req.method() == axum::http::Method::GET;
    let path = req.uri().path().to_string();
    let token = req
        .headers()
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(|t| t.trim().to_string());
    match cfg.decide(&path, is_get, token.as_deref()) {
        AuthOutcome::Allow => next.run(req).await,
        AuthOutcome::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized").into_response(),
        AuthOutcome::Forbidden => {
            (StatusCode::FORBIDDEN, "forbidden: read-only token").into_response()
        }
    }
}

// ---- discovery ----

async fn list_kinds() -> impl IntoResponse {
    Json(registry())
}

/// Prometheus text-format metrics — cluster-wide gauges from the store. Open (like
/// `/healthz`) so scrapers don't need a token; only aggregate counts, no payloads.
async fn metrics(State(st): State<ApiState>) -> impl IntoResponse {
    let apps = st.store.list("App", None).await.map(|l| l.items).unwrap_or_default();
    let nodes = st.store.list("Node", None).await.map(|l| l.items).unwrap_or_default();
    let services = st.store.list("Service", None).await.map(|l| l.items.len()).unwrap_or(0);
    let events = st.store.list("Event", None).await.map(|l| l.items.len()).unwrap_or(0);

    let ready = nodes.iter().filter(|n| n.status.get("ready").and_then(|v| v.as_bool()).unwrap_or(false)).count();
    let sandboxes: u64 = nodes.iter().filter_map(|n| n.status.get("sandbox_count").and_then(|v| v.as_u64())).sum();
    let desired: u64 = apps.iter().filter_map(|a| a.status.get("replicas").and_then(|v| v.as_u64())).sum();
    let running: u64 = apps.iter().filter_map(|a| a.status.get("readyReplicas").and_then(|v| v.as_u64())).sum();
    // Replicas the scheduler couldn't place (no fitting/ready node) — a key health signal.
    let pending = desired.saturating_sub(running);

    let mut b = String::new();
    let g = |b: &mut String, name: &str, help: &str, v: u64| {
        b.push_str(&format!("# HELP {name} {help}\n# TYPE {name} gauge\n{name} {v}\n"));
    };
    g(&mut b, "fleet_apps", "Number of Apps", apps.len() as u64);
    g(&mut b, "fleet_services", "Number of Services", services as u64);
    g(&mut b, "fleet_events", "Number of Events", events as u64);
    g(&mut b, "fleet_replicas_desired", "Desired App replicas", desired);
    g(&mut b, "fleet_replicas_ready", "Placed/ready App replicas", running);
    g(&mut b, "fleet_replicas_pending", "Desired replicas not yet placed", pending);
    g(&mut b, "fleet_sandboxes", "Running sandboxes across nodes", sandboxes);
    b.push_str("# HELP fleet_nodes Nodes by readiness\n# TYPE fleet_nodes gauge\n");
    b.push_str(&format!("fleet_nodes{{state=\"ready\"}} {ready}\n"));
    b.push_str(&format!("fleet_nodes{{state=\"notready\"}} {}\n", nodes.len() - ready));
    crate::metrics::render_http(&mut b);
    ([("content-type", "text/plain; version=0.0.4")], b)
}

// ---- helpers ----

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(e: StoreError) -> ApiError {
    let code = match &e {
        StoreError::NotFound { .. } => StatusCode::NOT_FOUND,
        StoreError::AlreadyExists { .. } | StoreError::Conflict(_) => StatusCode::CONFLICT,
        StoreError::Invalid(_) => StatusCode::BAD_REQUEST,
    };
    (code, Json(serde_json::json!({ "error": e.to_string() })))
}

/// Resolve a URL plural to its canonical kind, or 404.
fn kind_of(plural: &str) -> Result<String, ApiError> {
    resolve(plural).map(|k| k.kind).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("unknown kind '{plural}'") })),
        )
    })
}

#[derive(Deserialize)]
struct ListQuery {
    namespace: Option<String>,
    #[serde(default)]
    watch: bool,
}

// ---- collection: GET (list or watch) / POST (create) ----

async fn list_or_watch(
    State(st): State<ApiState>,
    Path(plural): Path<String>,
    Query(q): Query<ListQuery>,
) -> Result<axum::response::Response, ApiError> {
    let kind = kind_of(&plural)?;
    if q.watch {
        let stream = st
            .store
            .watch(&kind)
            .map(|ev| Ok::<Event, Infallible>(Event::default().json_data(&ev).unwrap_or_default()));
        return Ok(Sse::new(stream).into_response());
    }
    let list = st
        .store
        .list(&kind, q.namespace.as_deref())
        .await
        .map_err(err)?;
    Ok(Json(list).into_response())
}

async fn create(
    State(st): State<ApiState>,
    Path(plural): Path<String>,
    Json(mut obj): Json<Object>,
) -> Result<impl IntoResponse, ApiError> {
    let kind = kind_of(&plural)?;
    // The URL is authoritative for the kind; clients can't mismatch it.
    obj.kind = kind;
    obj.api_version = "core/v1".into();
    if obj.metadata.name.is_empty() {
        return Err(err(StoreError::Invalid("metadata.name is required".into())));
    }
    let created = st.store.create(obj).await.map_err(err)?;
    Ok((StatusCode::CREATED, Json(created)))
}

// ---- item: GET / PUT / DELETE ----

async fn get_one(
    State(st): State<ApiState>,
    Path((plural, namespace, name)): Path<(String, String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let kind = kind_of(&plural)?;
    let obj = st.store.get(&kind, &namespace, &name).await.map_err(err)?;
    Ok(Json(obj))
}

async fn update(
    State(st): State<ApiState>,
    Path((plural, namespace, name)): Path<(String, String, String)>,
    Json(mut obj): Json<Object>,
) -> Result<impl IntoResponse, ApiError> {
    let kind = kind_of(&plural)?;
    obj.kind = kind;
    obj.api_version = "core/v1".into();
    obj.metadata.namespace = namespace;
    obj.metadata.name = name;
    let updated = st.store.update(obj).await.map_err(err)?;
    Ok(Json(updated))
}

async fn delete_one(
    State(st): State<ApiState>,
    Path((plural, namespace, name)): Path<(String, String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let kind = kind_of(&plural)?;
    let removed = st
        .store
        .delete(&kind, &namespace, &name)
        .await
        .map_err(err)?;
    Ok(Json(removed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use fleet_api::MemoryStore;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn app() -> Router {
        router(Arc::new(MemoryStore::new()))
    }

    #[test]
    fn open_paths_bypass_auth() {
        for p in ["/", "/healthz", "/metrics", "/raft/append"] {
            assert!(is_open_path(p), "{p} should be open");
        }
        for p in ["/api/v1/apps", "/heartbeat"] {
            assert!(!is_open_path(p), "{p} should be guarded");
        }
    }

    #[test]
    fn auth_decisions_by_role_and_method() {
        let cfg = AuthConfig::new(["admin-tok".to_string()], ["view-tok".to_string()]);
        // open path: always allowed, even without a token
        assert_eq!(cfg.decide("/healthz", true, None), AuthOutcome::Allow);
        // guarded path, no/unknown token -> unauthorized
        assert_eq!(cfg.decide("/api/v1/apps", true, None), AuthOutcome::Unauthorized);
        assert_eq!(cfg.decide("/api/v1/apps", true, Some("nope")), AuthOutcome::Unauthorized);
        // admin may read and write
        assert_eq!(cfg.decide("/api/v1/apps", true, Some("admin-tok")), AuthOutcome::Allow);
        assert_eq!(cfg.decide("/api/v1/apps", false, Some("admin-tok")), AuthOutcome::Allow);
        // viewer may read but not write
        assert_eq!(cfg.decide("/api/v1/apps", true, Some("view-tok")), AuthOutcome::Allow);
        assert_eq!(cfg.decide("/api/v1/apps", false, Some("view-tok")), AuthOutcome::Forbidden);
    }

    #[test]
    fn kind_of_resolves_plural_or_errors() {
        assert_eq!(kind_of("apps").unwrap(), "App");
        assert_eq!(kind_of("networkpolicies").unwrap(), "NetworkPolicy");
        assert!(kind_of("bogus").is_err());
    }

    async fn json(resp: axum::response::Response) -> serde_json::Value {
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn http_crud_roundtrip() {
        let app = app();

        // POST /api/v1/apps (kind comes from the URL; body omits it)
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/apps")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"metadata":{"name":"web"},"spec":{"image":"x:1","replicas":2}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let created = json(resp).await;
        assert_eq!(created["kind"], "App");
        assert!(created["metadata"]["uid"].is_string());

        // GET the item back
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/apps/default/web")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(json(resp).await["spec"]["image"], "x:1");

        // unknown kind -> 404
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/bogus")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn discovery_lists_builtin_kinds() {
        let resp = app()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/kinds")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let kinds = json(resp).await;
        let names: Vec<&str> = kinds
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kind"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"App") && names.contains(&"Node"));
    }
}
