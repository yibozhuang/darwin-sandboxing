//! fleet-server — the control-plane apiserver.
//!
//! P0 is the generic REST surface over the [`Store`]: CRUD + watch (SSE) for every
//! kind, plus a discovery endpoint. Because it dispatches on the kind's *plural*
//! and stores the generic [`Object`] envelope, adding a kind (built-in or custom)
//! needs no new route. gRPC (agents), the scheduler, controllers, and Raft land in
//! later phases behind this same store seam.

pub mod bootstrap;
pub mod crd;
pub mod csr;
pub mod dns;
pub mod events;
pub mod jointicket;
pub mod liveness;
pub mod metrics;
pub mod namespace;
pub mod network;
pub mod openapi;
pub mod peercert;
pub mod placement;
pub mod proxy;
pub mod raft;
pub mod scheduler;
pub mod service;
pub mod subnet;
pub mod tls;
pub mod token;
pub mod ui;
pub mod volume;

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
        // Static segments win over the `:plural` wildcard below (same as /kinds), so this
        // doesn't shadow a kind named "version".
        .route("/api/v1/version", get(version))
        .route("/api/v1/:plural", get(list_or_watch).post(create))
        // Namespaced collection: list + create WITHIN a namespace (namespace in the path).
        // Tenants (namespace-scoped tokens) use these so access control is enforced on the
        // path — POST /api/v1/apps (namespace only in the body) stays cluster-admin-only.
        .route("/api/v1/:plural/:namespace", get(list_ns).post(create_ns))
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
    st.liveness
        .record(&hb.node, hb.sandbox_count, hb.sandbox_ips, hb.ready);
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

/// A token's access level. Admin may mutate; Viewer is read-only (GET); Node is what a
/// node agent gets — see [`Role::Node`].
#[derive(Clone, Copy, PartialEq)]
pub enum Role {
    Admin,
    /// A node agent. It reads cluster state and writes back only what it *owns*: its own
    /// Node object (registration + heartbeat) and Events. It may not **delete** anything,
    /// nor touch cluster-shaping kinds (Namespace, ResourceDefinition) — and, crucially, it
    /// may not write **Apps**. App specs are the control plane's; readiness/placement flow
    /// back out-of-band via the heartbeat, not an App PUT. A node has no legitimate reason
    /// to `PUT /api/v1/apps/...`, and allowing it let a single compromised node overwrite
    /// any App's spec (image/command) and so run its payload fleet-wide. So a compromised
    /// node can't drop workloads, reshape the cluster, or poison an App — which handing
    /// every node the admin token would allow.
    Node,
    Viewer,
}

/// The kinds (by plural) a `Role::Node` agent may write: its own registration/heartbeat and
/// Events. Everything else — Apps included — is read-only for a node (see [`Role::Node`] for
/// why Apps are deliberately *not* here). A full-object `PUT` carries a `spec`, and the
/// store's update replaces the whole object, so any write-access to Apps is spec-write
/// access; nodes get none.
const NODE_WRITABLE: &[&str] = &["nodes", "events"];

/// What a token maps to: a role, optionally **scoped to one namespace** (multi-tenancy).
/// `namespace: None` is cluster-wide; `Some(ns)` may only touch resources in `ns`.
#[derive(Clone)]
pub struct Principal {
    pub role: Role,
    pub namespace: Option<String>,
}

/// Marks a request as coming from a **namespace-scoped** (tenant) token. Attached by
/// the auth layer so a handler can refuse fields that only a cluster admin may set.
#[derive(Clone, Copy)]
pub struct TenantScoped;

/// API access control: bearer token -> principal. Empty means no auth (open).
#[derive(Clone, Default)]
pub struct AuthConfig {
    tokens: std::collections::HashMap<String, Principal>,
}

impl AuthConfig {
    pub fn new(
        admin: impl IntoIterator<Item = String>,
        viewer: impl IntoIterator<Item = String>,
    ) -> Self {
        let mut cfg = AuthConfig::default();
        for t in admin {
            cfg.tokens.insert(
                t,
                Principal {
                    role: Role::Admin,
                    namespace: None,
                },
            );
        }
        for t in viewer {
            cfg.tokens.entry(t).or_insert(Principal {
                role: Role::Viewer,
                namespace: None,
            });
        }
        cfg
    }
    /// Add a namespace-scoped admin token (a tenant): full read/write, but only within
    /// `namespace`; every other namespace (and cluster-wide ops) is forbidden.
    pub fn with_ns_token(mut self, namespace: impl Into<String>, token: impl Into<String>) -> Self {
        self.tokens.insert(
            token.into(),
            Principal {
                role: Role::Admin,
                namespace: Some(namespace.into()),
            },
        );
        self
    }
    /// Add a node-agent token ([`Role::Node`]): what every joining agent authenticates
    /// with, so no node ever needs the cluster admin token.
    pub fn with_node_token(mut self, token: impl Into<String>) -> Self {
        self.tokens.insert(
            token.into(),
            Principal {
                role: Role::Node,
                namespace: None,
            },
        );
        self
    }
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Pure authorization decision for a caller with no proven certificate identity.
    /// Production traffic goes through [`decide_as`](Self::decide_as), which also takes the
    /// peer identity; this is the no-certificate case, kept for the tests that predate it.
    #[cfg(test)]
    fn decide(
        &self,
        path: &str,
        method: &str,
        token: Option<&str>,
        target: Option<&str>,
    ) -> AuthOutcome {
        self.decide_as(path, method, token, target, None)
    }

    /// As [`decide`](Self::decide), plus the identity the caller's client certificate
    /// proved (`peer`), if any.
    ///
    /// This is what turns "some node" into "*this* node". With only a shared token every
    /// agent is indistinguishable, so any node could write any other node's status. A
    /// certificate is proof of possession — rustls validated it against the cluster CA —
    /// so when one is present we hold a `Role::Node` to acting **as itself**.
    ///
    /// Absent a certificate, a node token still works cluster-wide for node-writable
    /// kinds, unscoped to any one node — the bearer token alone proves "a node", not
    /// "which node".
    fn decide_as(
        &self,
        path: &str,
        method: &str,
        token: Option<&str>,
        target: Option<&str>,
        peer: Option<&str>,
    ) -> AuthOutcome {
        if is_open_path(path) {
            return AuthOutcome::Allow;
        }
        let Some(p) = token.and_then(|t| self.tokens.get(t)) else {
            return AuthOutcome::Unauthorized;
        };
        let is_get = method == "GET";
        // `…/exec` runs arbitrary commands inside a sandbox — cluster-admin only, whatever
        // the kind's normal rules say. Checked before anything else so no role can widen
        // its way into it (a node may write Apps, but must never exec on one).
        let is_exec = path.ends_with("/exec");
        match &p.namespace {
            // Cluster-scoped token.
            None => match p.role {
                Role::Admin => AuthOutcome::Allow,
                Role::Viewer if is_get => AuthOutcome::Allow,
                Role::Viewer => AuthOutcome::Forbidden,
                // A node agent: reads anything, writes only the kinds it reports on, and
                // never deletes.
                Role::Node if is_exec => AuthOutcome::Forbidden,
                Role::Node if is_get => AuthOutcome::Allow,
                Role::Node if method == "DELETE" => AuthOutcome::Forbidden,
                // Its liveness ping. `/heartbeat` is guarded (not an open path) and lives
                // outside `/api/v1`, so it has no plural to match below — without this arm
                // every node's heartbeat 403s and the whole cluster goes NotReady.
                Role::Node if path == "/heartbeat" => AuthOutcome::Allow,
                // Writing a Node object: with a proven identity, only its own. Without one
                // (no client cert), unchanged.
                Role::Node if plural_of(path) == Some("nodes") => {
                    match (peer, node_name_of(path)) {
                        (Some(me), Some(t)) if me != t => AuthOutcome::Forbidden,
                        _ => AuthOutcome::Allow,
                    }
                }
                Role::Node if plural_of(path).is_some_and(|p| NODE_WRITABLE.contains(&p)) => {
                    AuthOutcome::Allow
                }
                Role::Node => AuthOutcome::Forbidden,
            },
            // Namespace-scoped token (tenant): full access within its own namespace only.
            Some(ns) if target == Some(ns.as_str()) => AuthOutcome::Allow,
            Some(_) => AuthOutcome::Forbidden,
        }
    }
}

/// The object name from `/api/v1/nodes/<ns>/<name>` — i.e. which Node is being written.
/// `None` for a collection request (`POST /api/v1/nodes`), where the name is in the body.
fn node_name_of(path: &str) -> Option<&str> {
    let segs: Vec<&str> = path
        .strip_prefix("/api/v1/")?
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    // <plural>/<namespace>/<name>
    (segs.len() >= 3).then(|| segs[2])
}

/// The kind's plural from an `/api/v1/<plural>[/...]` path.
fn plural_of(path: &str) -> Option<&str> {
    path.strip_prefix("/api/v1/")?
        .split('/')
        .find(|s| !s.is_empty())
}

/// The namespace a request addresses: from the path (`/api/v1/<plural>/<ns>[/<name>]`) or
/// the `?namespace=` query on a collection request; `None` = cluster-wide / all namespaces.
fn target_namespace(path: &str, query: Option<&str>) -> Option<String> {
    let segs: Vec<&str> = path
        .strip_prefix("/api/v1/")
        .unwrap_or("")
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if segs.len() >= 2 {
        return Some(segs[1].to_string()); // .../<plural>/<namespace>[/<name>]
    }
    query
        .unwrap_or("")
        .split('&')
        .find_map(|kv| kv.strip_prefix("namespace="))
        .map(|s| s.to_string())
}

#[derive(Debug, PartialEq)]
enum AuthOutcome {
    Allow,
    Unauthorized,
    Forbidden,
}

/// Paths served without auth (health, metrics, UI, inter-node Raft RPCs).
fn is_open_path(path: &str) -> bool {
    // `/bootstrap` is open by design — it serves only the public CA cert, and a client
    // cannot verify TLS until it has that CA. See `crate::bootstrap`.
    //
    // `/api/v1/csr` is open too, but for the opposite reason: it does its own
    // authorization inline (mTLS self-identity for a renewal, a one-time join ticket for
    // a first join — see `crate::csr`'s module docs), because neither caller fits the
    // generic bearer-token model this middleware enforces for everything else. Minting a
    // ticket (`/api/v1/join-tickets`) is a different, ordinary admin action and stays
    // behind the normal gate below.
    path == "/"
        || path == "/healthz"
        || path == "/metrics"
        || path == "/bootstrap"
        || path == "/api/v1/csr"
        || path.starts_with("/raft/")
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
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    tracing::info!("apiserver stopped");
    Ok(())
}

/// Resolves on SIGTERM or SIGINT — the trigger for a graceful apiserver shutdown (stop
/// accepting new connections, let in-flight requests finish, then return so the process
/// exits cleanly). Without this the server ignored SIGTERM and had to be SIGKILL'd.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = term => {}
    }
    tracing::info!("shutdown signal received; draining apiserver");
}

/// Enforce token auth + RBAC on `/api/v1/*`; leaves the dashboard, health, and Raft
/// RPCs open. Viewer may only read (GET); Node may read + write the kinds it reports on
/// but never delete; mutations otherwise require Admin.
async fn auth(
    State(cfg): State<Arc<AuthConfig>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let target = target_namespace(&path, req.uri().query());
    let token = req
        .headers()
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(|t| t.trim().to_string());
    // The identity this connection's client certificate proved, if any — attached by the
    // TLS acceptor (see `peercert`). rustls already validated it against the cluster CA.
    let peer = req
        .extensions()
        .get::<crate::peercert::PeerIdentity>()
        .map(|p| p.0.clone());
    // Is this a namespace-scoped (tenant) token? Handlers use it to gate fields that
    // only a cluster admin may set — the decision above answers "may you touch this
    // namespace", not "are you the operator of this cluster".
    let tenant = token
        .as_deref()
        .and_then(|t| cfg.tokens.get(t))
        .is_some_and(|p| p.namespace.is_some());
    match cfg.decide_as(
        &path,
        &method,
        token.as_deref(),
        target.as_deref(),
        peer.as_deref(),
    ) {
        AuthOutcome::Allow => {
            let mut req = req;
            if tenant {
                req.extensions_mut().insert(TenantScoped);
            }
            next.run(req).await
        }
        AuthOutcome::Unauthorized => refuse(req, StatusCode::UNAUTHORIZED, "unauthorized").await,
        AuthOutcome::Forbidden => {
            refuse(
                req,
                StatusCode::FORBIDDEN,
                "forbidden: not permitted for this token/namespace",
            )
            .await
        }
    }
}

/// How much of a refused request's body we're willing to read just to be polite. Large
/// enough for any real spec, small enough that an unauthenticated caller can't make us
/// buffer whatever it likes.
const MAX_DRAIN: usize = 256 * 1024;

/// Refuse a request — without stranding the body it was still sending.
///
/// A rejected write arrives with a body. Answering without reading it leaves unread bytes
/// in the socket, and a connection closed with unread data is closed *abruptly* (a TCP
/// reset), which can destroy the response in flight: the client sees a transport error
/// instead of the 401/403 we carefully decided on. That turns "you may not do that" into
/// "something broke" — the wrong message, and a much harder one to debug. Reading the body
/// first lets the connection close cleanly and the status actually arrive.
///
/// A body over [`MAX_DRAIN`] is abandoned: that caller is already being refused, and
/// buffering an unbounded body on its say-so would be the worse bug.
async fn refuse(
    req: axum::extract::Request,
    status: StatusCode,
    msg: &'static str,
) -> axum::response::Response {
    let (_, body) = req.into_parts();
    let _ = axum::body::to_bytes(body, MAX_DRAIN).await;
    (status, msg).into_response()
}

/// Overlay the **live** heartbeat onto a Node being read.
///
/// Heartbeats deliberately never reach the durable store (see [`liveness`]) — at thousands
/// of nodes that would be thousands of disk writes per second. The consequence is that a
/// stored Node answers "is it ready?" but not "when did it last check in?": its
/// `status.heartbeat` is only the *registration* timestamp (kept because the scheduler
/// falls back to it during the registration→first-heartbeat gap). Reading that as a
/// heartbeat is how you end up reporting a healthy node as 12 minutes stale.
///
/// So compute the age here, from the in-memory feed, at read time. Server-side, because an
/// age is immune to client/server clock skew in a way a raw timestamp isn't.
fn with_liveness(mut o: Object, live: &liveness::Liveness) -> Object {
    if o.kind == "Node" {
        if let Some(b) = live.beat(&o.metadata.name) {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            o.status["heartbeat_age_secs"] = serde_json::json!(now.saturating_sub(b.last_seen));
            // The live sandbox count also comes from the heartbeat, not the store: per the
            // scale model the agent never writes it durably (that would be a write per
            // sandbox churn across every node). The stored `sandbox_count` is only the 0
            // stamped at registration, so overlay the live value here at read time, exactly
            // like the age above — otherwise `fleet get nodes` reports 0 sandboxes on a node
            // that is actually running some.
            o.status["sandbox_count"] = serde_json::json!(b.sandbox_count);
        }
    }
    o
}

// ---- discovery ----

async fn list_kinds() -> impl IntoResponse {
    Json(registry())
}

/// What version this control plane is running.
///
/// Guarded like the rest of `/api/v1` rather than open: a version string tells an
/// unauthenticated scanner exactly which CVEs to try, and every caller that needs it
/// (`fleet version`) already has a token. Version *skew* between the CLI, the control
/// plane, and the agents is the thing this exists to make visible — it is otherwise
/// invisible until something misbehaves.
async fn version() -> impl IntoResponse {
    Json(serde_json::json!({ "version": env!("CARGO_PKG_VERSION") }))
}

/// Prometheus text-format metrics — cluster-wide gauges from the store. Open (like
/// `/healthz`) so scrapers don't need a token; only aggregate counts, no payloads.
async fn metrics(State(st): State<ApiState>) -> impl IntoResponse {
    let apps = st
        .store
        .list("App", None)
        .await
        .map(|l| l.items)
        .unwrap_or_default();
    let nodes = st
        .store
        .list("Node", None)
        .await
        .map(|l| l.items)
        .unwrap_or_default();
    let services = st
        .store
        .list("Service", None)
        .await
        .map(|l| l.items.len())
        .unwrap_or(0);
    let events = st
        .store
        .list("Event", None)
        .await
        .map(|l| l.items.len())
        .unwrap_or(0);

    let ready = nodes
        .iter()
        .filter(|n| {
            n.status
                .get("ready")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        })
        .count();
    let sandboxes: u64 = st.liveness.total_sandboxes();
    let desired: u64 = apps
        .iter()
        .filter_map(|a| a.status.get("replicas").and_then(|v| v.as_u64()))
        .sum();
    let running: u64 = apps
        .iter()
        .filter_map(|a| a.status.get("readyReplicas").and_then(|v| v.as_u64()))
        .sum();
    // Replicas the scheduler couldn't place (no fitting/ready node) — a key health signal.
    let pending = desired.saturating_sub(running);

    let mut b = String::new();
    let g = |b: &mut String, name: &str, help: &str, v: u64| {
        b.push_str(&format!(
            "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {v}\n"
        ));
    };
    g(&mut b, "fleet_apps", "Number of Apps", apps.len() as u64);
    g(
        &mut b,
        "fleet_services",
        "Number of Services",
        services as u64,
    );
    g(&mut b, "fleet_events", "Number of Events", events as u64);
    g(
        &mut b,
        "fleet_replicas_desired",
        "Desired App replicas",
        desired,
    );
    g(
        &mut b,
        "fleet_replicas_ready",
        "Placed/ready App replicas",
        running,
    );
    g(
        &mut b,
        "fleet_replicas_pending",
        "Desired replicas not yet placed",
        pending,
    );
    g(
        &mut b,
        "fleet_sandboxes",
        "Running sandboxes across nodes",
        sandboxes,
    );
    b.push_str("# HELP fleet_nodes Nodes by readiness\n# TYPE fleet_nodes gauge\n");
    b.push_str(&format!("fleet_nodes{{state=\"ready\"}} {ready}\n"));
    b.push_str(&format!(
        "fleet_nodes{{state=\"notready\"}} {}\n",
        nodes.len() - ready
    ));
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

/// A resource name (or namespace) is not just a store key — it becomes a **path component**
/// on nodes. An App name flows into each replica id (`<app>-<n>`), which the agent turns into
/// a volume dir and keg turns into `~/.keg/containers/<id>` via `join()` — and keg
/// `remove_dir_all`s that dir before unpacking. So a name containing a path separator or `..`
/// is a path-traversal primitive: creating an App named `../../tmp/x` would make an agent
/// (often root) delete and overwrite an arbitrary directory on every node it schedules to.
/// Reject anything that isn't a plain single-segment token — deliberately conservative, but
/// wide enough for every real name (letters, digits, `-`, `.`, `_`).
fn valid_resource_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.contains("..")
        && !s.starts_with('.')
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
}

/// Reject a bad resource name/namespace with a 400 (see [`valid_resource_name`]).
fn check_name(field: &str, val: &str) -> Result<(), ApiError> {
    if !valid_resource_name(val) {
        return Err(err(StoreError::Invalid(format!(
            "invalid {field} {val:?}: must be a single path-safe token (letters, digits, \
             '-', '.', '_'; no '/', no '..')"
        ))));
    }
    Ok(())
}

/// A POSIX-ish environment variable name: `[A-Za-z_][A-Za-z0-9_]*`. Rejects `=` and
/// newlines, so a volume's `env` can't inject extra sandbox env entries.
fn valid_env_name(s: &str) -> bool {
    let mut cs = s.chars();
    matches!(cs.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && cs.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Kind-specific spec admission. Today: an App's `spec.volumes[].name` becomes a host
/// path component (a directory the agent creates and mounts read+write into the
/// sandbox), so it MUST be path-safe — `check_name` only guards `metadata.*`, not spec
/// fields, so an unvalidated volume name would be a path-traversal primitive. The
/// optional `env` is interpolated into the sandbox environment, so it must be a plain
/// env-var name (no `=`/newline injection).
fn validate_spec(kind: &str, obj: &Object, tenant: bool) -> Result<(), ApiError> {
    if kind != "App" {
        return Ok(());
    }
    // Parse into the typed spec FIRST. The store keeps specs as free-form JSON, and
    // every consumer reads them back with `unwrap_or_default()` — so a spec that
    // doesn't deserialize wouldn't fail here, it would silently become an EMPTY App
    // and the workload would quietly do nothing. Rejecting at the edge turns that into
    // an error the author sees, and it enforces the typed shape (e.g. a reclaim policy
    // on a host path is not a field that exists, so it is refused here).
    let spec: fleet_api::kinds::AppSpec = serde_json::from_value(obj.spec.clone())
        .map_err(|e| err(StoreError::Invalid(format!("invalid App spec: {e}"))))?;

    for v in &spec.volumes {
        // A volume name becomes a directory the agent creates and shares into the
        // sandbox, so it must be a path-safe single token.
        if !fleet_api::kinds::valid_volume_name(&v.name) {
            return Err(err(StoreError::Invalid(format!(
                "invalid volume name {:?}: letters, digits, '-', '_' only \
                 (no '/', no '.', no '..')",
                v.name
            ))));
        }
        // `env` is interpolated into the sandbox environment.
        if let Some(ev) = &v.env {
            if !valid_env_name(ev) {
                return Err(err(StoreError::Invalid(format!(
                    "invalid volume env {ev:?}: must be an env-var name \
                     ([A-Za-z_][A-Za-z0-9_]*)"
                ))));
            }
        }
        // A host path names a location outside fleet's control, so a tenant granting
        // itself one would be privilege escalation onto the node. Cluster-admin only;
        // the node's own allow-list still has the final say.
        if v.source.host_path().is_some() && tenant {
            return Err(err(StoreError::Invalid(
                "spec.volumes[].source.hostPath is cluster-admin only".into(),
            )));
        }
    }
    Ok(())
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
    let mut list = st
        .store
        .list(&kind, q.namespace.as_deref())
        .await
        .map_err(err)?;
    list.items = list
        .items
        .into_iter()
        .map(|o| with_liveness(o, &st.liveness))
        .collect();
    Ok(Json(list).into_response())
}

async fn create(
    State(st): State<ApiState>,
    Path(plural): Path<String>,
    tenant: Option<axum::extract::Extension<TenantScoped>>,
    Json(mut obj): Json<Object>,
) -> Result<impl IntoResponse, ApiError> {
    let kind = kind_of(&plural)?;
    // The URL is authoritative for the kind; clients can't mismatch it.
    obj.kind = kind;
    obj.api_version = "core/v1".into();
    check_name("metadata.name", &obj.metadata.name)?;
    if !obj.metadata.namespace.is_empty() {
        check_name("metadata.namespace", &obj.metadata.namespace)?;
    }
    validate_spec(&obj.kind, &obj, tenant.is_some())?;
    let created = st.store.create(obj).await.map_err(err)?;
    Ok((StatusCode::CREATED, Json(created)))
}

/// List a kind within one namespace (`GET /api/v1/:plural/:namespace`).
async fn list_ns(
    State(st): State<ApiState>,
    Path((plural, namespace)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let kind = kind_of(&plural)?;
    let mut list = st.store.list(&kind, Some(&namespace)).await.map_err(err)?;
    list.items = list
        .items
        .into_iter()
        .map(|o| with_liveness(o, &st.liveness))
        .collect();
    Ok(Json(list))
}

/// Create in a namespace (`POST /api/v1/:plural/:namespace`) — the path namespace is
/// authoritative, so a tenant token can't create into someone else's namespace.
async fn create_ns(
    State(st): State<ApiState>,
    Path((plural, namespace)): Path<(String, String)>,
    tenant: Option<axum::extract::Extension<TenantScoped>>,
    Json(mut obj): Json<Object>,
) -> Result<impl IntoResponse, ApiError> {
    let kind = kind_of(&plural)?;
    obj.kind = kind;
    obj.api_version = "core/v1".into();
    check_name("namespace", &namespace)?;
    obj.metadata.namespace = namespace;
    check_name("metadata.name", &obj.metadata.name)?;
    validate_spec(&obj.kind, &obj, tenant.is_some())?;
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
    Ok(Json(with_liveness(obj, &st.liveness)))
}

async fn update(
    State(st): State<ApiState>,
    Path((plural, namespace, name)): Path<(String, String, String)>,
    tenant: Option<axum::extract::Extension<TenantScoped>>,
    Json(mut obj): Json<Object>,
) -> Result<impl IntoResponse, ApiError> {
    let kind = kind_of(&plural)?;
    obj.kind = kind;
    obj.api_version = "core/v1".into();
    // Name + namespace arrive as URL path segments; percent-decoding can still smuggle a
    // `..`, so validate them here too (see `valid_resource_name`).
    check_name("namespace", &namespace)?;
    check_name("name", &name)?;
    obj.metadata.namespace = namespace;
    obj.metadata.name = name;
    validate_spec(&obj.kind, &obj, tenant.is_some())?;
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
        for p in ["/", "/healthz", "/metrics", "/raft/append", "/api/v1/csr"] {
            assert!(is_open_path(p), "{p} should be open");
        }
        // csr does its own auth inline; minting the ticket it consumes stays guarded.
        for p in ["/api/v1/apps", "/heartbeat", "/api/v1/join-tickets"] {
            assert!(!is_open_path(p), "{p} should be guarded");
        }
    }

    #[test]
    fn auth_decisions_by_role_and_method() {
        let cfg = AuthConfig::new(["admin-tok".to_string()], ["view-tok".to_string()]);
        let n: Option<&str> = None;
        // open path: always allowed, even without a token
        assert_eq!(cfg.decide("/healthz", "GET", None, n), AuthOutcome::Allow);
        // guarded path, no/unknown token -> unauthorized
        assert_eq!(
            cfg.decide("/api/v1/apps", "GET", None, n),
            AuthOutcome::Unauthorized
        );
        assert_eq!(
            cfg.decide("/api/v1/apps", "GET", Some("nope"), n),
            AuthOutcome::Unauthorized
        );
        // admin may read and write
        assert_eq!(
            cfg.decide("/api/v1/apps", "GET", Some("admin-tok"), n),
            AuthOutcome::Allow
        );
        assert_eq!(
            cfg.decide("/api/v1/apps", "PUT", Some("admin-tok"), n),
            AuthOutcome::Allow
        );
        // viewer may read but not write
        assert_eq!(
            cfg.decide("/api/v1/apps", "GET", Some("view-tok"), n),
            AuthOutcome::Allow
        );
        assert_eq!(
            cfg.decide("/api/v1/apps", "PUT", Some("view-tok"), n),
            AuthOutcome::Forbidden
        );
    }

    #[test]
    fn node_token_reads_all_writes_only_what_it_reports_never_deletes() {
        let cfg = AuthConfig::new(["admin-tok".to_string()], []).with_node_token("node-tok");
        let n: Option<&str> = None;
        let d = |path: &str, m: &str| cfg.decide(path, m, Some("node-tok"), n);

        // Reads: an agent needs the whole cluster picture.
        for p in [
            "/api/v1/apps",
            "/api/v1/services",
            "/api/v1/networkpolicies",
            "/api/v1/nodes/default/alpha",
        ] {
            assert_eq!(d(p, "GET"), AuthOutcome::Allow, "node should read {p}");
        }
        // Its liveness ping — the agent POSTs this every few seconds. It is NOT an open
        // path and lives outside /api/v1, so it needs an explicit arm; without it every
        // node 403s, goes NotReady, and nothing schedules anywhere.
        assert_eq!(
            d("/heartbeat", "POST"),
            AuthOutcome::Allow,
            "a node MUST be able to heartbeat"
        );
        // ...but the heartbeat endpoint is still guarded for everyone else.
        assert_eq!(
            cfg.decide("/heartbeat", "POST", None, n),
            AuthOutcome::Unauthorized,
            "/heartbeat must not be open"
        );
        // Writes: only the kinds it owns (register/heartbeat, Events) — never Apps.
        assert_eq!(d("/api/v1/nodes", "POST"), AuthOutcome::Allow);
        assert_eq!(d("/api/v1/nodes/default/alpha", "PUT"), AuthOutcome::Allow);
        assert_eq!(
            d("/api/v1/apps/default/web", "PUT"),
            AuthOutcome::Forbidden,
            "a node must not write Apps (spec-overwrite escalation)"
        );
        assert_eq!(d("/api/v1/events", "POST"), AuthOutcome::Allow);
        // ...but never deletes — a compromised node can't drop workloads.
        assert_eq!(
            d("/api/v1/apps/default/web", "DELETE"),
            AuthOutcome::Forbidden
        );
        assert_eq!(
            d("/api/v1/nodes/default/alpha", "DELETE"),
            AuthOutcome::Forbidden
        );
        // ...and can't reshape the cluster.
        assert_eq!(d("/api/v1/namespaces", "POST"), AuthOutcome::Forbidden);
        assert_eq!(
            d("/api/v1/resourcedefinitions", "POST"),
            AuthOutcome::Forbidden
        );
        // An unknown token is still unauthorized.
        assert_eq!(
            cfg.decide("/api/v1/apps", "GET", Some("nope"), n),
            AuthOutcome::Unauthorized
        );
    }

    #[test]
    fn exec_subresource_is_admin_only() {
        let cfg = AuthConfig::new(["admin-tok".to_string()], ["view-tok".to_string()])
            .with_node_token("node-tok")
            .with_ns_token("team-a", "a-tok");
        let n: Option<&str> = None;
        let exec = "/api/v1/apps/default/web/exec";
        // A node token may NOT write Apps at all: a full-object PUT carries a spec, and
        // letting a node overwrite an App's image/command would turn one compromised node
        // into fleet-wide code execution. Readiness flows via the heartbeat, not an App PUT.
        assert_eq!(
            cfg.decide("/api/v1/apps/default/web", "PUT", Some("node-tok"), n),
            AuthOutcome::Forbidden,
            "a node must not write Apps (spec-overwrite escalation)"
        );
        assert_eq!(
            cfg.decide(exec, "POST", Some("node-tok"), n),
            AuthOutcome::Forbidden,
            "a node must never exec"
        );
        assert_eq!(
            cfg.decide(exec, "POST", Some("view-tok"), n),
            AuthOutcome::Forbidden,
            "a viewer must never exec"
        );
        assert_eq!(
            cfg.decide(exec, "POST", None, n),
            AuthOutcome::Unauthorized,
            "no token, no exec"
        );
        // Cluster admin may; and a tenant admin may within their own namespace.
        assert_eq!(
            cfg.decide(exec, "POST", Some("admin-tok"), n),
            AuthOutcome::Allow
        );
        assert_eq!(
            cfg.decide(
                "/api/v1/apps/team-a/web/exec",
                "POST",
                Some("a-tok"),
                Some("team-a")
            ),
            AuthOutcome::Allow,
            "a tenant may exec into its own App"
        );
        // Logs are a read: a viewer may read them.
        assert_eq!(
            cfg.decide("/api/v1/apps/default/web/logs", "GET", Some("view-tok"), n),
            AuthOutcome::Allow
        );
    }

    /// The point of per-node certificates: a node that has proven who it is may act only
    /// as itself. With a shared token alone, any agent could overwrite any other node's
    /// status (mark it NotReady, strip its capacity, misreport its address) — indistinguish-
    /// able from the real thing, because every agent presents the same secret.
    #[test]
    fn a_node_with_a_proven_identity_can_only_write_itself() {
        let cfg = AuthConfig::new(["admin-tok".to_string()], []).with_node_token("node-tok");
        let n: Option<&str> = None;
        let as_bravo =
            |path: &str, m: &str| cfg.decide_as(path, m, Some("node-tok"), n, Some("bravo.local"));

        // Its own Node object: allowed.
        assert_eq!(
            as_bravo("/api/v1/nodes/default/bravo.local", "PUT"),
            AuthOutcome::Allow,
            "a node must be able to report its own status"
        );
        // Somebody else's: refused, even though the token is valid and Node-role.
        assert_eq!(
            as_bravo("/api/v1/nodes/default/charlie.local", "PUT"),
            AuthOutcome::Forbidden,
            "a node must not be able to write another node's status"
        );
        // Reads are still cluster-wide — an agent needs the whole picture to reconcile.
        assert_eq!(
            as_bravo("/api/v1/nodes/default/charlie.local", "GET"),
            AuthOutcome::Allow
        );
        // The rest of the Node-role limits still hold with an identity present.
        assert_eq!(
            as_bravo("/api/v1/nodes/default/bravo.local", "DELETE"),
            AuthOutcome::Forbidden,
            "a node still may not delete itself"
        );
        assert_eq!(
            as_bravo("/api/v1/apps/default/web/exec", "POST"),
            AuthOutcome::Forbidden,
            "a node still may not exec"
        );
        // Apps: even with a proven identity, a node may not write an App — the spec is the
        // control plane's, and readiness flows via the heartbeat, not an App PUT.
        assert_eq!(
            as_bravo("/api/v1/apps/default/web", "PUT"),
            AuthOutcome::Forbidden
        );
        // Registration (POST to the collection) has no name in the path — the body carries
        // it — so it stays allowed; the identity check applies to writes of a named Node.
        assert_eq!(as_bravo("/api/v1/nodes", "POST"), AuthOutcome::Allow);

        // An admin with a certificate is not restricted to a node name.
        assert_eq!(
            cfg.decide_as(
                "/api/v1/nodes/default/charlie.local",
                "PUT",
                Some("admin-tok"),
                n,
                Some("some-cert")
            ),
            AuthOutcome::Allow
        );
    }

    /// Certificates are being rolled out; agents that have not been issued one yet present
    /// only a token. They must keep working — this cannot be a flag day — but they get the
    /// old, unscoped behaviour, which is exactly why the certificate is the upgrade.
    #[test]
    fn a_node_without_a_certificate_keeps_the_old_unscoped_behaviour() {
        let cfg = AuthConfig::new(["admin".to_string()], []).with_node_token("node-tok");
        let n: Option<&str> = None;
        assert_eq!(
            cfg.decide_as(
                "/api/v1/nodes/default/charlie",
                "PUT",
                Some("node-tok"),
                n,
                None
            ),
            AuthOutcome::Allow,
            "no certificate -> unchanged behaviour (no flag day)"
        );
        // ...and `decide` (no peer at all) must behave identically to passing None.
        assert_eq!(
            cfg.decide("/api/v1/nodes/default/charlie", "PUT", Some("node-tok"), n),
            AuthOutcome::Allow
        );
    }

    #[test]
    fn node_name_of_extracts_the_target() {
        assert_eq!(
            node_name_of("/api/v1/nodes/default/alpha.local"),
            Some("alpha.local")
        );
        // A collection write carries the name in the body, not the path.
        assert_eq!(node_name_of("/api/v1/nodes"), None);
        assert_eq!(node_name_of("/api/v1/nodes/default"), None);
        assert_eq!(node_name_of("/healthz"), None);
    }

    #[test]
    fn plural_of_extracts_kind() {
        assert_eq!(plural_of("/api/v1/apps"), Some("apps"));
        assert_eq!(plural_of("/api/v1/apps/default/web"), Some("apps"));
        assert_eq!(plural_of("/healthz"), None);
    }

    #[test]
    fn namespace_scoped_tokens_are_isolated() {
        let cfg = AuthConfig::new(["admin".to_string()], [])
            .with_ns_token("team-a", "a-tok")
            .with_ns_token("team-b", "b-tok");
        // tenant A: full access within team-a (read + write)
        assert_eq!(
            cfg.decide(
                "/api/v1/apps/team-a/web",
                "GET",
                Some("a-tok"),
                Some("team-a")
            ),
            AuthOutcome::Allow
        );
        assert_eq!(
            cfg.decide("/api/v1/apps/team-a", "PUT", Some("a-tok"), Some("team-a")),
            AuthOutcome::Allow
        );
        // tenant A into team-b -> forbidden
        assert_eq!(
            cfg.decide(
                "/api/v1/apps/team-b/web",
                "GET",
                Some("a-tok"),
                Some("team-b")
            ),
            AuthOutcome::Forbidden
        );
        // tenant A on a cluster-wide (all-namespaces) op -> forbidden
        assert_eq!(
            cfg.decide("/api/v1/apps", "GET", Some("a-tok"), None),
            AuthOutcome::Forbidden
        );
        // cluster admin still reaches any namespace
        assert_eq!(
            cfg.decide(
                "/api/v1/apps/team-b/web",
                "PUT",
                Some("admin"),
                Some("team-b")
            ),
            AuthOutcome::Allow
        );
    }

    #[test]
    fn target_namespace_from_path_and_query() {
        assert_eq!(
            target_namespace("/api/v1/apps/team-a/web", None).as_deref(),
            Some("team-a")
        );
        assert_eq!(
            target_namespace("/api/v1/apps/team-a", None).as_deref(),
            Some("team-a")
        );
        assert_eq!(
            target_namespace("/api/v1/apps", Some("namespace=team-a")).as_deref(),
            Some("team-a")
        );
        assert_eq!(target_namespace("/api/v1/apps", None), None);
    }

    /// The version endpoint must not be reachable without a token: telling an anonymous
    /// scanner exactly which build you run is free CVE targeting, and every legitimate
    /// caller (`fleet version`) already authenticates.
    #[test]
    fn version_endpoint_requires_a_token() {
        let cfg = AuthConfig::new(["admin-tok".to_string()], ["view-tok".to_string()]);
        let n: Option<&str> = None;
        assert_eq!(
            cfg.decide("/api/v1/version", "GET", None, n),
            AuthOutcome::Unauthorized,
            "version must not be public"
        );
        // Any authenticated reader may see it.
        assert_eq!(
            cfg.decide("/api/v1/version", "GET", Some("view-tok"), n),
            AuthOutcome::Allow
        );
        assert_eq!(
            cfg.decide("/api/v1/version", "GET", Some("admin-tok"), n),
            AuthOutcome::Allow
        );
        // It must not be mistaken for an open path either.
        assert!(!is_open_path("/api/v1/version"));
    }

    /// A stored Node's `status.heartbeat` is its *registration* time, not a heartbeat —
    /// heartbeats never reach the store. Reading it as liveness reported healthy nodes as
    /// minutes stale. The live age must come from the in-memory feed, at read time.
    #[tokio::test]
    async fn node_reads_carry_the_live_heartbeat_not_the_registration_time() {
        let live = liveness::Liveness::default();
        let mut node = Object::new("Node", "alpha");
        // Registered long ago; that must NOT be mistaken for the heartbeat.
        node.status = serde_json::json!({ "ready": true, "heartbeat": 1_000_000_u64 });

        // Never seen: no live age at all (rather than a wrong one).
        let bare = with_liveness(node.clone(), &live);
        assert!(
            bare.status.get("heartbeat_age_secs").is_none(),
            "a node that never checked in must not report a heartbeat age"
        );
        // The stale registration timestamp is left untouched for the scheduler's fallback.
        assert_eq!(
            bare.status.get("heartbeat").and_then(|v| v.as_u64()),
            Some(1_000_000)
        );

        // A stored Node's sandbox_count is only the 0 stamped at registration; the live
        // value never reaches the store, so before any heartbeat it stays 0.
        node.status = serde_json::json!({ "ready": true, "sandbox_count": 0 });
        assert_eq!(
            with_liveness(node.clone(), &live)
                .status
                .get("sandbox_count")
                .and_then(|v| v.as_u64()),
            Some(0),
            "no heartbeat yet: the registration count stands"
        );

        // Once it beats, the age is fresh — despite the ancient registration time — and the
        // live sandbox count is overlaid over the stale registration 0.
        live.record("alpha", 3, Default::default(), Default::default());
        let fresh = with_liveness(node.clone(), &live);
        let age = fresh
            .status
            .get("heartbeat_age_secs")
            .and_then(|v| v.as_u64())
            .expect("a node that just beat must report an age");
        assert!(age < 5, "just-beat node should be ~0s old, got {age}s");
        assert_eq!(
            fresh.status.get("sandbox_count").and_then(|v| v.as_u64()),
            Some(3),
            "the live sandbox count from the heartbeat must be surfaced, not the stored 0"
        );

        // Only Nodes get enriched — this is Node liveness, not a general field.
        let app = Object::new("App", "web");
        assert!(with_liveness(app, &live)
            .status
            .get("heartbeat_age_secs")
            .is_none());
    }

    #[test]
    fn kind_of_resolves_plural_or_errors() {
        assert_eq!(kind_of("apps").unwrap(), "App");
        assert_eq!(kind_of("networkpolicies").unwrap(), "NetworkPolicy");
        assert!(kind_of("bogus").is_err());
    }

    #[test]
    fn resource_names_reject_path_traversal() {
        // Real names still pass.
        for ok in [
            "web",
            "db-0",
            "team-a",
            "alpha.local",
            "my_app",
            "widgets.example.com",
        ] {
            assert!(valid_resource_name(ok), "{ok} should be accepted");
        }
        // The dangerous shapes: a name here becomes `<app>-<n>` and then a path component on
        // a node, where keg `remove_dir_all`s it — so `/` and `..` must never get through.
        for bad in [
            "",
            "../../tmp/x",
            "a/b",
            "..",
            ".",
            "foo/..",
            "x/../../etc",
            ".hidden",
            "-leading",
            "a\nb",
            "a b",
        ] {
            assert!(!valid_resource_name(bad), "{bad:?} must be rejected");
        }
    }

    #[tokio::test]
    async fn create_rejects_a_traversal_name() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let app = router(store);
        // POST an App whose name is a path-traversal payload -> 400, not stored.
        let body = serde_json::json!({ "metadata": { "name": "../../../tmp/pwn" } });
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/apps")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn env_names_reject_injection() {
        for ok in ["PGDATA", "DATA_DIR", "_x", "A1"] {
            assert!(valid_env_name(ok), "{ok} should be accepted");
        }
        for bad in ["", "1BAD", "A=B", "A\nB", "A B", "A-B", "a.b"] {
            assert!(!valid_env_name(bad), "{bad:?} must be rejected");
        }
    }

    /// A volume that silently dropped a setting is a data-loss trap: a manifest saying
    /// `reclaim: retain` in the wrong place would look accepted while the data was
    /// reclaimed on delete. Unknown keys must fail loudly.
    #[tokio::test]
    async fn unknown_volume_keys_are_rejected_not_ignored() {
        for bad in [
            serde_json::json!({ "name": "d", "reclaim": "retain" }), // pre-restructure shape
            serde_json::json!({ "name": "s", "hostPath": "/var/run/x" }), // ditto
            serde_json::json!({ "name": "d", "enviroment": "X" }),   // typo
        ] {
            let body = serde_json::json!({
                "metadata": { "name": "a" },
                "spec": { "image": "x:1", "volumes": [bad] }
            });
            let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
            let resp = router(store)
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/apps")
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "must reject: {body}"
            );
        }
    }

    /// The source shape makes "a host path with a reclaim policy" unrepresentable —
    /// `reclaim` lives only on the managed variant — and an unknown key inside a
    /// source is rejected rather than silently ignored.
    #[tokio::test]
    async fn reclaim_cannot_be_attached_to_a_host_path() {
        let body = serde_json::json!({
            "metadata": { "name": "svc" },
            "spec": { "image": "x:1", "volumes": [
                { "name": "sock",
                  "source": { "hostPath": { "path": "/var/run/x.sock", "reclaim": "retain" } } }
            ]}
        });
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let resp = router(store)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/apps")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "a reclaim policy on a host path must not be accepted"
        );
    }

    #[tokio::test]
    async fn host_path_is_cluster_admin_only() {
        let app = |tenant: bool| {
            let o = serde_json::json!({
                "metadata": { "name": "svc" },
                "spec": { "image": "x:1", "volumes": [
                    { "name": "sock", "source": { "hostPath": { "path": "/var/run/x.sock" } } }
                ]}
            });
            (o, tenant)
        };
        // A cluster admin may set it.
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let (body, _) = app(false);
        let resp = router(store)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/apps")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED, "admin may set hostPath");

        // A namespace-scoped tenant may not — that would be escalation onto the node.
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let (body, _) = app(true);
        let mut req = Request::builder()
            .method("POST")
            .uri("/api/v1/apps")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        req.extensions_mut().insert(TenantScoped);
        let resp = router(store).oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "tenant must not set hostPath"
        );
    }

    #[tokio::test]
    async fn create_rejects_unsafe_volume_name_and_env() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let app = router(store);
        // A path-traversal volume name -> 400.
        let bad_name = serde_json::json!({
            "metadata": { "name": "db" },
            "spec": { "image": "x:1", "volumes": [{ "name": "../../etc" }] }
        });
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/apps")
                    .header("content-type", "application/json")
                    .body(Body::from(bad_name.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "traversal volume name"
        );
        // An env value that would inject a second env entry -> 400.
        let bad_env = serde_json::json!({
            "metadata": { "name": "db" },
            "spec": { "image": "x:1", "volumes": [{ "name": "data", "env": "A=x\nB" }] }
        });
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/apps")
                    .header("content-type", "application/json")
                    .body(Body::from(bad_env.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "injecting volume env"
        );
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
