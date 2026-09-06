// SPDX-License-Identifier: MIT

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
pub mod holder;
pub mod jointicket;
pub mod liveness;
pub mod metrics;
pub mod namespace;
pub mod network;
pub mod oidc;
pub mod openapi;
pub mod peercert;
pub mod placement;
pub mod proxy;
pub mod raft;
pub mod scheduler;
pub mod service;
pub mod subnet;
pub mod summary;
pub mod tls;
pub mod token;
pub mod ui;
pub mod volume;
pub mod webauth;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, Sse};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use fleet_api::{registry, resolve, Object, Store, StoreError};
use serde::Deserialize;
use std::collections::BTreeMap;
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
        .route("/assets/*path", get(crate::ui::asset))
        .route("/healthz", get(|| async { "ok" }))
        .route("/metrics", get(metrics))
        .route("/heartbeat", axum::routing::post(heartbeat))
        .route("/api/v1/kinds", get(list_kinds))
        // Static segments win over the `:plural` wildcard below (same as /kinds), so this
        // doesn't shadow a kind named "version".
        .route("/api/v1/version", get(version))
        // Cluster backup. Server-side rather than a client loop over the kinds, because
        // the normal read path REDACTS Secrets — a client-driven backup would silently
        // omit exactly the thing the restore story depends on. Cluster-admin only
        // (`is_snapshot` in `decide_as`).
        .route("/api/v1/snapshot", get(snapshot))
        // One bounded cluster rollup, so a dashboard's landing page doesn't have to
        // download every Node and App to draw twenty numbers. See `crate::summary`.
        .route("/api/v1/summary", get(summary))
        .route("/api/v1/:plural", get(list_or_watch).post(create))
        // Namespaced collection: list + create WITHIN a namespace (namespace in the path).
        // Tenants (namespace-scoped tokens) use these so access control is enforced on the
        // path — POST /api/v1/apps (namespace only in the body) stays cluster-admin-only.
        .route("/api/v1/:plural/:namespace", get(list_ns).post(create_ns))
        .route(
            "/api/v1/:plural/:namespace/:name",
            get(get_one).put(update).delete(delete_one),
        )
        // Secret DELIVERY. Deliberately its own path rather than a flag on the generic
        // GET: the generic read redacts, and the two have completely different
        // authorization (any reader vs. only a node running this secret's workload).
        // Keeping them apart means a change to one cannot silently widen the other.
        .route(
            "/api/v1/secrets/:namespace/:name/deliver",
            get(deliver_secret),
        )
        // The recipient set a client should wrap a new Secret for. The CLIENT never
        // enumerates nodes — a namespace-scoped token cannot see them at all — so the
        // control plane chooses and hands back {id, public_key} pairs. This is what lets a
        // Secret be born with live node holders and no operator device online.
        .route(
            "/api/v1/secrets/:namespace/:name/recipients",
            get(secret_recipients),
        )
        // The dashboard is a single-page app: a deep link like `/apps/default/web` is a
        // route only the browser knows, so an unmatched GET returns the app rather than
        // a 404. `crate::ui::fallback` still 404s anything under `/api/` or `/raft/`.
        .fallback(get(crate::ui::fallback))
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
    /// What each sandbox is measured to be consuming. Absent from an older agent, which
    /// simply means this node reports no usage — never that it is idle.
    #[serde(default)]
    usage: BTreeMap<String, crate::liveness::SandboxUsage>,
    /// Replicas running the current spec here, and replicas running an outdated one.
    /// Only the node can compute this (the fingerprint is built from what it resolved for
    /// the replica), and the rolling-update budget is decided from it — see
    /// `crate::scheduler`.
    #[serde(default)]
    updated: std::collections::BTreeSet<String>,
    #[serde(default)]
    stale: std::collections::BTreeSet<String>,
}

/// Record a node heartbeat in memory (never the durable store).
///
/// **The node name is authorized against the client certificate when there is one**, the
/// same rule `deliver_secret` states: identity comes from the certificate, never from the
/// body, so a node cannot act as another node.
///
/// A heartbeat is what makes a Node *live*, and liveness is a security decision, not just a
/// status field: the holder controller re-wraps every Secret for any live node publishing a
/// `secrets_key`, and `fleet trustee reseed` picks its targets the same way. Taking the name
/// from the body unchecked let any holder of a node token make an arbitrary name live —
/// including a Node object it had written itself — and so collect wraps of every Secret in
/// the cluster.
///
/// With no client certificate the behaviour is unchanged, matching how `decide_as` already
/// treats a bare node token: it proves "a node", not "which node". That is a deliberate,
/// documented posture for token-only clusters — this closes the gap for clusters running
/// mTLS, where the identity is actually available and was simply not being consulted.
async fn heartbeat(
    State(st): State<ApiState>,
    peer: Option<axum::extract::Extension<crate::peercert::PeerIdentity>>,
    Json(hb): Json<Heartbeat>,
) -> impl IntoResponse {
    if let Some(axum::extract::Extension(crate::peercert::PeerIdentity(me))) = peer {
        if me != hb.node {
            tracing::warn!(
                claimed = %hb.node, identity = %me,
                "refusing a heartbeat for another node's name"
            );
            return StatusCode::FORBIDDEN;
        }
    }
    // Only after the name is authorized above: measured usage is recorded under the node
    // name, so accepting it from an unverified body would let one node's identity carry
    // another's figures.
    st.liveness.record_report(
        &hb.node,
        crate::liveness::Report {
            sandbox_count: hb.sandbox_count,
            sandbox_ips: hb.sandbox_ips,
            ready: hb.ready,
            usage: hb.usage,
            updated: hb.updated,
            stale: hb.stale,
        },
    );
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
#[derive(Clone, Copy, PartialEq, Debug)]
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
///
/// A bearer token is resolved to a [`Principal`] two ways, in order: a **static token**
/// (admin/viewer/tenant, configured here) or, if that misses, a validated **OIDC** token
/// (`oidc`). A node presents no token at all — it authenticates by its certificate, handled
/// in [`decide_as`](Self::decide_as).
#[derive(Clone, Default)]
pub struct AuthConfig {
    tokens: std::collections::HashMap<String, Principal>,
    /// OIDC bearer validation (the human auth path). `None` = OIDC not configured.
    oidc: Option<std::sync::Arc<crate::oidc::Verifier>>,
    /// Browser session-cookie validation (the BFF login path — see [`crate::webauth`]).
    /// `None` = no browser login configured. Shares its key with the `/auth/*` handlers.
    session: Option<std::sync::Arc<crate::webauth::Session>>,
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
    /// Enable OIDC bearer-token validation (see [`crate::oidc`]).
    pub fn with_oidc(mut self, verifier: std::sync::Arc<crate::oidc::Verifier>) -> Self {
        self.oidc = Some(verifier);
        self
    }
    /// Enable browser session-cookie validation (see [`crate::webauth`]). Pass the same
    /// [`Session`](crate::webauth::Session) the `/auth/*` handlers mint with.
    pub fn with_session(mut self, session: std::sync::Arc<crate::webauth::Session>) -> Self {
        self.session = Some(session);
        self
    }
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty() && self.oidc.is_none() && self.session.is_none()
    }

    /// Resolve a bearer token to a principal: a static token first, then a validated OIDC
    /// token. `None` if the token names no one (or there is no token). Node identity does
    /// not come through here — it is proven by a client certificate in [`decide_as`].
    fn resolve(&self, token: Option<&str>) -> Option<Principal> {
        let t = token?;
        if let Some(p) = self.tokens.get(t) {
            return Some(p.clone());
        }
        self.oidc.as_ref().and_then(|v| v.verify(t))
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
    /// A node authenticates by that certificate **alone**: rustls validated it against the
    /// cluster CA, and `valid_node_name` keeps a node's CN from ever colliding with the
    /// control plane's own client identity, so a valid node CN *is* the node credential —
    /// there is no shared node token. The same CN turns "some node" into "*this* node", so
    /// a node may write only its own status (see the `nodes` arm below).
    ///
    /// A static bearer token is how everyone who holds one — admin, viewer, a namespace
    /// tenant — authenticates; it is matched first, and only falls through to the
    /// certificate when it names no principal.
    ///
    /// The request path resolves the caller itself (bearer *or* session cookie) and calls
    /// [`decide_with`](Self::decide_with) directly; this token-only wrapper is the surface
    /// the auth tests are written against.
    #[cfg(test)]
    fn decide_as(
        &self,
        path: &str,
        method: &str,
        token: Option<&str>,
        target: Option<&str>,
        peer: Option<&str>,
    ) -> AuthOutcome {
        self.decide_with(path, method, self.resolve(token), target, peer)
    }

    /// The authorization decision for an already-resolved caller. `principal` is whoever a
    /// bearer token (static or OIDC) *or* a browser session cookie resolved to; the request
    /// middleware supplies it. A `None` principal still authenticates as a node when a valid
    /// node client certificate is present (`peer`) — nothing else is anyone.
    fn decide_with(
        &self,
        path: &str,
        method: &str,
        principal: Option<Principal>,
        target: Option<&str>,
        peer: Option<&str>,
    ) -> AuthOutcome {
        if is_open_path(path) {
            return AuthOutcome::Allow;
        }
        let p = match principal {
            Some(p) => p,
            None => match peer {
                Some(cn) if crate::csr::valid_node_name(cn) => Principal {
                    role: Role::Node,
                    namespace: None,
                },
                _ => return AuthOutcome::Unauthorized,
            },
        };
        let is_get = method == "GET";
        // `…/exec` runs arbitrary commands inside a sandbox. The flag exists to keep a NODE
        // out of it: a node may write Apps (it reports on them), but must never exec on one,
        // so the `Role::Node` arm below denies it explicitly. The other roles need no special
        // flag — a viewer's exec is a POST and falls through to Forbidden, an admin may exec
        // anywhere, and a namespace tenant may exec only within its own namespace (the same
        // boundary as any write it is allowed, and no wider than the code it can already run
        // there by deploying an App). It is NOT cluster-admin-only.
        let is_exec = path.ends_with("/exec");
        // A snapshot is EVERY object in EVERY namespace — including Secrets in their
        // sealed form, which the normal read path redacts. Cluster-admin only, checked
        // here so no read-flavoured rule below can reach it: `Role::Viewer if is_get` and
        // `Role::Node if is_get` would both otherwise allow it, handing a viewer or any
        // single node the whole cluster's object graph.
        let is_snapshot = path == "/api/v1/snapshot";
        match &p.namespace {
            // Cluster-scoped token.
            None => match p.role {
                Role::Admin => AuthOutcome::Allow,
                _ if is_snapshot => AuthOutcome::Forbidden,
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
            // ...plus the two PUBLIC KEY DIRECTORIES, read-only. Sealing a Secret means
            // checking the recipient set the control plane offers against the keys the
            // cluster actually published — and both of those kinds are cluster-scoped, so
            // without this a tenant cannot create a Secret in its OWN namespace at all.
            //
            // It has to be these very collections rather than a purpose-built endpoint:
            // the check is only worth anything because it reads the same objects an
            // operator audits with `fleet get nodes` / `fleet trustee list`. A separate
            // endpoint could be served different content by a hostile control plane, which
            // is precisely the party being checked.
            //
            // Read-only, collections only, and neither carries a private key: a Trustee
            // holds a published public key, a Node's `secrets_key` is public by nature.
            Some(_) if is_get && matches!(path, "/api/v1/trustees" | "/api/v1/nodes") => {
                AuthOutcome::Allow
            }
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
        // Only NAMESPACED kinds put a namespace here. For a cluster-scoped kind the URL is
        // `.../<plural>/<name>`, so reading segment 1 as a namespace would let a tenant
        // authorize itself against any cluster-scoped object whose NAME happens to equal
        // its namespace — `/api/v1/trustees/<ns>` or `/api/v1/nodes/<ns>` — which is
        // privilege escalation, not a naming coincidence. A tenant has no business with a
        // cluster-scoped object at all, so return None and let the tenant arm refuse.
        if resolve(segs[0]).is_some_and(|k| !k.namespaced) {
            return None;
        }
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
    !is_guarded_path(path)
}

/// The paths this middleware guards. Stated as the **guarded** set rather than the open
/// one, because the open side is now open-ended: the dashboard is a single-page app, so
/// a deep link like `/apps/default/web` is a route only the browser knows, and the
/// router answers every unmatched path with the app's `index.html` (see
/// [`crate::ui::fallback`]). Enumerating those client routes here would mean a reload of
/// a page the dashboard added yesterday 401s today.
///
/// That inversion is safe for exactly one reason: **everything outside this set serves
/// the compiled-in static bundle, which carries no cluster data.** The dashboard fetches
/// what it renders through `/api/v1`, with a bearer token, like any other client.
///
/// So the rule for adding a route: **anything that reads or writes cluster state belongs
/// under `/api/`** — where it is guarded by default — and this function is the reason.
/// A new data-serving path outside `/api/` would be unauthenticated.
fn is_guarded_path(path: &str) -> bool {
    // `/api/v1/csr` is the exception inside the guarded prefix: it does its own
    // authorization inline (mTLS self-identity to renew, a one-time join ticket to join
    // for the first time — see `crate::csr`), because neither caller fits the generic
    // bearer-token model. Minting the ticket it consumes (`/api/v1/join-tickets`) is an
    // ordinary admin action and stays guarded.
    if path == "/api/v1/csr" {
        return false;
    }
    // `/heartbeat` lives outside `/api/v1` for scale-model reasons (it never touches the
    // store), but it is a node credential doing a write and is guarded like one.
    path.starts_with("/api/") || path == "/heartbeat"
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

/// The BFF session cookie's value from a request, if present (set by `webauth`'s
/// `/auth/callback`). Same-origin, so the browser sends it automatically on `/api/` calls.
fn session_cookie(req: &axum::extract::Request) -> Option<String> {
    let raw = req
        .headers()
        .get(axum::http::header::COOKIE)?
        .to_str()
        .ok()?;
    for pair in raw.split(';') {
        if let Some(v) = pair
            .trim()
            .strip_prefix(crate::webauth::SESSION_COOKIE)
            .and_then(|r| r.strip_prefix('='))
        {
            return Some(v.to_string());
        }
    }
    None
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
    // Resolve the caller once, from a bearer token (static or OIDC) or, failing that, a
    // browser session cookie set by the BFF login (see `webauth`). A node presents neither
    // — its certificate (`peer`) is handled in `decide_with`.
    let principal = cfg.resolve(token.as_deref()).or_else(|| {
        cfg.session
            .as_ref()
            .and_then(|s| session_cookie(&req).and_then(|c| s.verify(&c)))
    });
    // Is this a namespace-scoped (tenant) caller? Handlers use it to gate fields that
    // only a cluster admin may set — the decision below answers "may you touch this
    // namespace", not "are you the operator of this cluster".
    let tenant = principal.as_ref().is_some_and(|p| p.namespace.is_some());
    match cfg.decide_with(
        &path,
        &method,
        principal,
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
/// Strip a `Secret`'s sealed data before it leaves the apiserver.
///
/// A Secret is **write-only over the API**: even a cluster admin can create or replace one
/// but never read it back. That is not a courtesy — the whole design rests on the control
/// plane being unable to hand out secret material, and a read path that returns ciphertext
/// plus wrapped keys hands an attacker with API access everything a node would get.
///
/// The wrapped keys are as sensitive as the ciphertext: together they are the secret to
/// anyone who also holds a recipient's private key. So `spec` is emptied entirely, and only
/// the key NAMES survive, in a field that is clearly not the spec.
///
/// Applied at EVERY egress: get, list, list-within-namespace, and the watch stream. The
/// watch is the easy one to forget, and it streams objects continuously.
fn redact_for_read(mut o: Object) -> Object {
    if o.kind != "Secret" {
        return o;
    }
    let keys: Vec<String> = serde_json::from_value::<fleet_api::kinds::SecretSpec>(o.spec.clone())
        .map(|s| s.data.keys().cloned().collect())
        .unwrap_or_default();
    // Not left under `spec`: a client that did `get -o yaml | apply -f -` would otherwise
    // round-trip a redacted spec straight back and destroy the secret. Keeping it out of
    // `spec` means such a write is missing `data` entirely, which admission refuses.
    o.spec = serde_json::json!({});
    o.status["keys"] = serde_json::json!(keys);
    o
}

/// A node's published secrets key decides who receives a wrapped copy of **every** Secret:
/// the holder controller re-wraps for any live node carrying one, and `fleet trustee reseed`
/// picks its targets the same way. Accept it only from a caller whose client certificate
/// proves it *is* that node.
///
/// Without this, one node token reaches every secret in the cluster. A collection
/// `POST /api/v1/nodes` carries the name in the body, not the path, so the RBAC layer's
/// per-node scoping cannot bind it (`node_name_of` returns `None` there — by design). The
/// caller writes a Node it invented, publishes a key it holds, makes the name live, and the
/// holder controller does the rest on its own.
///
/// The key is **dropped rather than the write refused**, because that is the existing
/// meaning of a node without one: "simply ineligible to hold Secrets" (see the agent's
/// registration). And it costs nothing real — `deliver_secret` already requires a client
/// certificate, so a node that cannot present one could never be delivered a secret to
/// begin with. A token-only cluster is therefore no worse off than it already was.
/// Status fields the SERVER computes and a client may therefore never write.
///
/// Each is derived at read time — from in-memory liveness, or from a walk of every App's
/// placement — and injected by [`with_liveness`] / the `?allocation=true` path. None of
/// them has a legitimate writer, so any value arriving on a write is either a confused
/// client echoing an object it read back, or a forgery.
///
/// Deliberately NOT here: `heartbeat`. The agent writes that at registration and the
/// scheduler falls back to it to decide liveness during the registration→first-heartbeat
/// gap ([`crate::scheduler`]), so stripping it would make every freshly-registered node
/// look dead and reschedule the cluster.
const COMPUTED_STATUS: &[(&str, &str)] = &[
    // What the node's agent measured, and what the scheduler committed to it.
    ("Node", "used"),
    ("Node", "allocated"),
    ("Node", "heartbeat_age_secs"),
    // Only ever the constant 0 an agent stamps at registration; the live value comes
    // from the heartbeat, so a stored one is never read and only ever misleads.
    ("Node", "sandbox_count"),
    // The same measurement resolved per replica.
    ("App", "usage"),
    // Where each replica actually is on the network. Policy is compiled from it, so a
    // client-supplied value would be a client choosing its own firewall rules.
    ("App", "addresses"),
];

/// Drop client-supplied values for [`COMPUTED_STATUS`] before a write reaches the store.
///
/// Read-time injection alone is not enough, and that gap was real: `with_liveness` only
/// *overrides* these when there is something live to override them with. On a node whose
/// agent reports nothing — an older agent, one that cannot measure, or simply one that is
/// down — a stored value survives untouched and is served to every reader as though it
/// had been measured, and folded into the cluster rollup. Anything holding a node
/// credential could write one: `nodes` is node-writable, and without mTLS a node token
/// proves "a node", not "which node".
///
/// Stripping on the way in rather than overwriting on the way out is the stronger of the
/// two: it keeps the store's contents honest, so a snapshot, a Raft replica, or any
/// future reader that does not go through the injection path cannot inherit the lie.
fn strip_computed_status(obj: &mut Object) {
    let Some(status) = obj.status.as_object_mut() else {
        return;
    };
    for (kind, field) in COMPUTED_STATUS {
        if obj.kind == *kind {
            status.remove(*field);
        }
    }
}

fn guard_secrets_key(obj: &mut Object, peer: Option<&str>) {
    if obj.kind != "Node" {
        return;
    }
    // ANY non-null value counts as a claim, not just a well-formed string. Checking for a
    // non-empty string would let `secrets_key: 42` or `secrets_key: {}` past the guard and
    // into the store — inert today, because every consumer reads it with `as_str()`, but
    // that is a property of the readers, not of what was stored. The guard should not
    // depend on every present and future reader rejecting the same shapes.
    //
    // `null` is not a claim: the agent sends it verbatim for a node that has no key
    // (`secrets_key.map(b64)` on a `None`).
    let claims_key = obj.status.get("secrets_key").is_some_and(|v| !v.is_null());
    if !claims_key || peer == Some(obj.metadata.name.as_str()) {
        return;
    }
    tracing::warn!(
        node = %obj.metadata.name,
        identity = peer.unwrap_or("<none>"),
        "dropping a secrets_key published without a client certificate proving that node; \
         it will not be eligible to hold Secrets"
    );
    if let Some(m) = obj.status.as_object_mut() {
        m.remove("secrets_key");
    }
}

fn with_liveness(mut o: Object, live: &liveness::View<'_>) -> Object {
    if o.kind == "Node" {
        let Some(b) = live.beat(&o.metadata.name) else {
            // No heartbeat: strip any STORED age, so this field is only ever derived from
            // the in-memory feed. It is otherwise forgeable, because a Node's status is
            // carried verbatim by `fleet restore` — a crafted snapshot could ship
            // `heartbeat_age_secs: 0` on a node that does not exist and, with nothing to
            // overwrite it, every client reading this endpoint would see a live node.
            //
            // That matters beyond cosmetics: `fleet trustee reseed` picks re-wrap targets
            // by this field, so a forged one would have it wrap every Secret in the cluster
            // for a key the attacker supplied. Server-side controllers were never exposed —
            // they consult `Liveness` directly — but a client has no other way to ask, so
            // the answer it is given has to be the real one.
            //
            // Only the derived age is stripped. The stored `heartbeat` timestamp stays: the
            // scheduler uses it deliberately as the registration→first-beat fallback.
            if let Some(m) = o.status.as_object_mut() {
                m.remove("heartbeat_age_secs");
            }
            return o;
        };
        {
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
        // What the node MEASURED, as opposed to what its Apps reserved. Injected on read
        // from the same in-memory liveness as the heartbeat age, and for the same reason:
        // it changes every few seconds on every node, and writing that durably is exactly
        // the churn the scale model forbids.
        //
        // Absent when the node reports none — an older agent, or a runtime that cannot
        // measure. A caller must be able to tell that apart from "measured, and idle".
        if let Some(u) = live.node_usage(&o.metadata.name) {
            o.status["used"] = serde_json::json!(u);
        }
    }
    // The same measurement, resolved per replica. An App already carries the map that
    // says which node each replica landed on, so this is a lookup per replica in the
    // App's own placement — bounded by that App's replicas, not by the cluster.
    //
    // Without it a busy node is a dead end: you can see the machine is at 90% and not
    // which of the replicas on it is responsible.
    if o.kind == "App" {
        // Both maps are resolved from the SAME placement before anything is written back,
        // so the borrow ends before the injection begins.
        let (usage, addresses) = {
            let placement = o.status.get("placement").and_then(|p| p.as_object());
            let pairs: Vec<(&String, &str)> = placement
                .into_iter()
                .flatten()
                .filter_map(|(replica, node)| Some((replica, node.as_str()?)))
                .collect();
            let usage: serde_json::Map<String, serde_json::Value> = pairs
                .iter()
                .filter_map(|(replica, node)| {
                    let u = live.sandbox_usage(node, replica)?;
                    Some(((*replica).clone(), serde_json::json!(u)))
                })
                .collect();
            // Each replica's overlay IP, from the same heartbeats. An agent compiles
            // network policy from this rather than from Service endpoints, so a policy
            // covers Apps that publish no ports and doesn't lapse while a replica is
            // briefly unready.
            let addresses: serde_json::Map<String, serde_json::Value> = pairs
                .iter()
                .filter_map(|(replica, node)| {
                    let ip = live.sandbox_ip(node, replica)?;
                    Some(((*replica).clone(), serde_json::json!(ip)))
                })
                .collect();
            (usage, addresses)
        };
        if !usage.is_empty() {
            o.status["usage"] = serde_json::Value::Object(usage);
        }
        if !addresses.is_empty() {
            o.status["addresses"] = serde_json::Value::Object(addresses);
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
    if kind == "Config" {
        return validate_config(obj);
    }
    if kind == "Secret" {
        return validate_secret(obj);
    }
    if kind == "Trustee" {
        return validate_trustee(obj, tenant);
    }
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

    // A canary is a percentage. Anything above 100 would silently mean "all of them",
    // which is the opposite of what someone writing `canary: 250` meant to say.
    if let Some(pct) = spec.canary {
        if pct > 100 {
            return Err(err(StoreError::Invalid(format!(
                "spec.canary is a percentage of replicas: {pct} is not in 0..=100"
            ))));
        }
    }
    // Affinity names another App in this namespace, and the name reaches the scheduler's
    // per-node bookkeeping key — hold it to the same rule as any other resource name.
    if let Some(af) = &spec.affinity {
        for name in af.with.iter().chain(&af.away_from) {
            check_name("spec.affinity", name)?;
        }
        // Naming yourself is a contradiction either way: every node running this App
        // already runs it (so `awayFrom` can never be satisfied), and `with` would require
        // the App to already be somewhere before it can be placed anywhere.
        if af
            .with
            .iter()
            .chain(&af.away_from)
            .any(|n| *n == obj.metadata.name)
        {
            return Err(err(StoreError::Invalid(
                "spec.affinity must name other Apps, not this one".into(),
            )));
        }
    }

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
        // A projected Config is fetched by name in the App's own namespace, and the name
        // reaches the agent's store lookup. Hold it to the same single-token rule as any
        // other resource name so a crafted reference can't become a path or a traversal.
        if let Some(name) = v.source.config() {
            check_name("spec.volumes[].source.config.name", name)?;
        }
        if let Some(name) = v.source.secret() {
            check_name("spec.volumes[].source.secret.name", name)?;
        }
    }
    Ok(())
}

/// Admission for a `Trustee`.
///
/// Enrolling one adds a party that can recover **every** Secret in the cluster, so this is
/// the most consequential write in the API. Cluster-admin only — a namespace-scoped token
/// must never be able to add a recovery-capable device, since that would let a single
/// tenant obtain every other tenant's secrets.
fn validate_trustee(obj: &Object, tenant: bool) -> Result<(), ApiError> {
    if tenant {
        return Err(err(StoreError::Invalid(
            "Trustee is cluster-admin only: a trustee can recover every Secret in every \
             namespace"
                .into(),
        )));
    }
    let spec: fleet_api::kinds::TrusteeSpec = serde_json::from_value(obj.spec.clone())
        .map_err(|e| err(StoreError::Invalid(format!("invalid Trustee spec: {e}"))))?;
    // A malformed key would produce a trustee that silently cannot decrypt anything —
    // discovered during a recovery, which is the worst possible time.
    let raw = fleet_api::envelope::unb64_raw(&spec.public_key).ok_or_else(|| {
        err(StoreError::Invalid(
            "Trustee public_key is not base64".into(),
        ))
    })?;
    if raw.len() != 65 || raw[0] != 0x04 {
        return Err(err(StoreError::Invalid(format!(
            "Trustee public_key must be an uncompressed X9.63 P-256 point (65 bytes \
             starting 0x04); got {} bytes",
            raw.len()
        ))));
    }
    Ok(())
}

/// Admission for a `Secret`. Same file-name rule as a `Config` — its keys become files on
/// the node — but the size cap applies to the SEALED form, since that is what lands in the
/// Raft log (ciphertext plus one wrapped key per recipient).
fn validate_secret(obj: &Object) -> Result<(), ApiError> {
    let spec: fleet_api::kinds::SecretSpec = serde_json::from_value(obj.spec.clone())
        .map_err(|e| err(StoreError::Invalid(format!("invalid Secret spec: {e}"))))?;
    if spec.data.is_empty() {
        // Refusing this is what makes the redacted read shape safe: a client doing
        // `get -o yaml | apply -f -` sends back a spec with no data, and that must be an
        // error rather than a silent wipe.
        return Err(err(StoreError::Invalid(
            "Secret spec.data is empty — a Secret is write-only, so a spec read back from \
             the API cannot be re-applied; supply the sealed values"
                .into(),
        )));
    }
    for (k, sealed) in &spec.data {
        if !fleet_api::kinds::valid_config_key(k) {
            return Err(err(StoreError::Invalid(format!(
                "invalid Secret key {k:?}: it becomes a file name — letters, digits, \
                 '-', '_', '.' only, and may not start with '.' or '-'"
            ))));
        }
        if sealed.ciphertext.is_empty() {
            return Err(err(StoreError::Invalid(format!(
                "Secret key {k:?} has no ciphertext — values must be sealed by the client, \
                 never sent in plain text"
            ))));
        }
        // Two entries for one recipient makes "which wrap is current?" ambiguous, and the
        // holder controller and `fleet drain` both count recipients — a repeat would
        // report redundancy that does not exist.
        if sealed.has_duplicate_recipients() {
            return Err(err(StoreError::Invalid(format!(
                "Secret key {k:?} lists a recipient more than once"
            ))));
        }
    }
    let total = serde_json::to_vec(&spec).map(|v| v.len()).unwrap_or(0);
    if total > fleet_api::kinds::CONFIG_MAX_BYTES {
        return Err(err(StoreError::Invalid(format!(
            "Secret is {total} bytes sealed; the limit is {}",
            fleet_api::kinds::CONFIG_MAX_BYTES
        ))));
    }
    Ok(())
}

/// Admission for a `Config`: its keys become file names and its size lands in the Raft
/// log, so both are bounded here rather than on the node.
fn validate_config(obj: &Object) -> Result<(), ApiError> {
    let spec: fleet_api::kinds::ConfigSpec = serde_json::from_value(obj.spec.clone())
        .map_err(|e| err(StoreError::Invalid(format!("invalid Config spec: {e}"))))?;
    let mut total = 0usize;
    for (k, v) in &spec.data {
        if !fleet_api::kinds::valid_config_key(k) {
            return Err(err(StoreError::Invalid(format!(
                "invalid Config key {k:?}: it becomes a file name — letters, digits, \
                 '-', '_', '.' only, and may not start with '.' or '-'"
            ))));
        }
        total += k.len() + v.len();
    }
    if total > fleet_api::kinds::CONFIG_MAX_BYTES {
        return Err(err(StoreError::Invalid(format!(
            "Config is {total} bytes; the limit is {} — Configs are replicated to every \
             control plane in the Raft log and its snapshots",
            fleet_api::kinds::CONFIG_MAX_BYTES
        ))));
    }
    Ok(())
}

#[derive(Deserialize)]
struct ListQuery {
    namespace: Option<String>,
    #[serde(default)]
    watch: bool,
    /// Cap the number of items in the RESPONSE. See [`paginate`] for what this does
    /// and, importantly, what it does not do.
    limit: Option<usize>,
    /// Resume token from a previous page's `continue` — the last key it returned.
    #[serde(rename = "continue")]
    continue_token: Option<String>,
    /// Nodes only: also report what the scheduler has committed to each node
    /// (`status.allocated`). Opt-in because it costs a walk of every App's placement
    /// map, and most readers (the agent, the CLI's `get nodes`) don't want it.
    #[serde(default)]
    allocation: bool,
}

/// The `continue` token for a page: the object's store key, which is what the page
/// after it resumes from. Opaque to clients by contract, readable by design — an
/// operator debugging a stuck page should be able to see where it stopped.
fn page_token(o: &Object) -> String {
    format!("{}/{}", o.metadata.namespace, o.metadata.name)
}

/// Bound a list response to `limit` items, resuming after `continue_token`.
///
/// **This bounds the response, not the store scan.** The backing store still walks the
/// kind; what a page saves is serializing thousands of objects and shipping them to a
/// browser, which is the cost that actually makes a 5000-node list unusable in a UI.
/// Honest naming matters here: a caller who believes this makes the read cheap on the
/// server will build the wrong thing on top of it.
///
/// The ordering is the store's — a `BTreeMap` keyed by `(kind, namespace, name)` — so
/// paging is stable and gap-free within a snapshot, and the returned `resource_version`
/// is the revision every page of that walk belongs to.
fn paginate(
    items: Vec<Object>,
    limit: Option<usize>,
    after: Option<&str>,
) -> (Vec<Object>, Option<String>) {
    let mut items = items;
    if let Some(after) = after {
        // Strictly after the token, so the object it names is not served twice.
        let start = items
            .iter()
            .position(|o| page_token(o).as_str() > after)
            .unwrap_or(items.len());
        items.drain(..start);
    }
    match limit {
        // A limit at or above what's left is the last page: no continue token, so a
        // client loop terminates without an extra empty round trip.
        Some(n) if n < items.len() => {
            items.truncate(n);
            let next = items.last().map(page_token);
            (items, next)
        }
        _ => (items, None),
    }
}

// ---- collection: GET (list or watch) / POST (create) ----

async fn list_or_watch(
    State(st): State<ApiState>,
    Path(plural): Path<String>,
    Query(q): Query<ListQuery>,
) -> Result<axum::response::Response, ApiError> {
    let kind = kind_of(&plural)?;
    if q.watch {
        // Redact here too: a watch streams whole objects, and it is the path most easily
        // forgotten when adding a kind whose contents must not leave the control plane.
        let stream = st.store.watch(&kind).map(|ev| {
            let ev = ev.map_object(redact_for_read);
            Ok::<Event, Infallible>(Event::default().json_data(&ev).unwrap_or_default())
        });
        return Ok(Sse::new(stream).into_response());
    }
    let mut list = st
        .store
        .list(&kind, q.namespace.as_deref())
        .await
        .map_err(err)?;
    // Page BEFORE enriching: allocation is the expensive part, and there is no reason
    // to compute it for objects this response will not carry.
    let (items, next) = paginate(list.items, q.limit, q.continue_token.as_deref());
    list.continue_token = next;
    list.items = enrich(items, &st, q.allocation).await;
    Ok(Json(list).into_response())
}

/// Apply the read-time overlays every egress shares: redact Secrets, fold in live
/// heartbeat data, and — only when asked — each Node's committed allocation.
async fn enrich(items: Vec<Object>, st: &ApiState, allocation: bool) -> Vec<Object> {
    // One acquisition of the liveness lock for the whole page, not one per object and —
    // since usage became per-replica — one per replica on top of that. Every node in the
    // cluster contends for this same lock to record its heartbeat, so the cost of taking
    // it repeatedly is paid by node liveness, not by the reader. See `Liveness::read`.
    //
    // Scoped tightly: the view is dropped before redaction, so the lock is never held
    // across the serialization work, and `enrich` is async but never awaits while it is
    // held (a `MutexGuard` held across an await would not compile here, which is the
    // property that keeps this honest).
    let items: Vec<Object> = {
        let live = st.liveness.read();
        items.into_iter().map(|o| with_liveness(o, &live)).collect()
    };
    let mut items: Vec<Object> = items.into_iter().map(redact_for_read).collect();
    if allocation && items.iter().any(|o| o.kind == "Node") {
        let apps = st
            .store
            .list("App", None)
            .await
            .map(|l| l.items)
            .unwrap_or_default();
        let by_node = crate::summary::allocation_by_node(&apps);
        for o in items.iter_mut().filter(|o| o.kind == "Node") {
            // A node with nothing placed on it reports a zero allocation rather than
            // no allocation: "0 of 8 cores committed" is the answer, and omitting the
            // field would make an idle node indistinguishable from one the caller
            // never asked about.
            let a = by_node.get(&o.metadata.name).copied().unwrap_or_default();
            o.status["allocated"] = serde_json::json!(a);
        }
    }
    items
}

/// The cluster rollup. See [`crate::summary`] for why this exists rather than having
/// clients aggregate the list endpoints themselves.
async fn summary(State(st): State<ApiState>) -> Result<impl IntoResponse, ApiError> {
    let s = crate::summary::gather(&st.store, &st.liveness)
        .await
        .map_err(err)?;
    Ok(Json(s))
}

async fn create(
    State(st): State<ApiState>,
    Path(plural): Path<String>,
    Query(q): Query<ListQuery>,
    tenant: Option<axum::extract::Extension<TenantScoped>>,
    peer: Option<axum::extract::Extension<crate::peercert::PeerIdentity>>,
    Json(mut obj): Json<Object>,
) -> Result<impl IntoResponse, ApiError> {
    let kind = kind_of(&plural)?;
    // The URL is authoritative for the kind; clients can't mismatch it.
    obj.kind = kind;
    obj.api_version = "core/v1".into();
    // The RBAC layer authorized this write against the namespace it derived from the URL —
    // for a bare collection POST that is the `?namespace=` query. The STORED namespace must
    // therefore be that same one, never whatever the body claims. Trusting the body would let
    // a tenant authorized for its own namespace (`?namespace=mine`, which is what the layer
    // checked) set `metadata.namespace` to another and write across the tenant boundary — a
    // 201 into someone else's namespace. When there is no query namespace the caller is
    // cluster-wide (a tenant is refused there, so only an admin reaches it) and the body is
    // trusted, which is also how a cluster-scoped kind with no namespace is created.
    if let Some(ns) = q.namespace {
        obj.metadata.namespace = ns;
    }
    check_name("metadata.name", &obj.metadata.name)?;
    if !obj.metadata.namespace.is_empty() {
        check_name("metadata.namespace", &obj.metadata.namespace)?;
    }
    guard_secrets_key(&mut obj, peer.as_ref().map(|p| p.0 .0.as_str()));
    strip_computed_status(&mut obj);
    validate_spec(&obj.kind, &obj, tenant.is_some())?;
    let created = st.store.create(obj).await.map_err(err)?;
    Ok((StatusCode::CREATED, Json(created)))
}

/// List a kind within one namespace (`GET /api/v1/:plural/:namespace`).
async fn list_ns(
    State(st): State<ApiState>,
    Path((plural, namespace)): Path<(String, String)>,
    Query(q): Query<ListQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let kind = kind_of(&plural)?;
    let mut list = st.store.list(&kind, Some(&namespace)).await.map_err(err)?;
    let (items, next) = paginate(list.items, q.limit, q.continue_token.as_deref());
    list.continue_token = next;
    list.items = enrich(items, &st, q.allocation).await;
    Ok(Json(list))
}

/// Create in a namespace (`POST /api/v1/:plural/:namespace`) — the path namespace is
/// authoritative, so a tenant token can't create into someone else's namespace.
async fn create_ns(
    State(st): State<ApiState>,
    Path((plural, namespace)): Path<(String, String)>,
    tenant: Option<axum::extract::Extension<TenantScoped>>,
    peer: Option<axum::extract::Extension<crate::peercert::PeerIdentity>>,
    Json(mut obj): Json<Object>,
) -> Result<impl IntoResponse, ApiError> {
    let kind = kind_of(&plural)?;
    obj.kind = kind;
    obj.api_version = "core/v1".into();
    check_name("namespace", &namespace)?;
    obj.metadata.namespace = namespace;
    check_name("metadata.name", &obj.metadata.name)?;
    guard_secrets_key(&mut obj, peer.as_ref().map(|p| p.0 .0.as_str()));
    strip_computed_status(&mut obj);
    validate_spec(&obj.kind, &obj, tenant.is_some())?;
    let created = st.store.create(obj).await.map_err(err)?;
    Ok((StatusCode::CREATED, Json(created)))
}

// ---- item: GET / PUT / DELETE ----

async fn get_one(
    State(st): State<ApiState>,
    Path((plural, namespace, name)): Path<(String, String, String)>,
    Query(q): Query<ListQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let kind = kind_of(&plural)?;
    let obj = st.store.get(&kind, &namespace, &name).await.map_err(err)?;
    // Reads the same options a list does, so `?allocation=true` means the same thing on
    // one Node as on all of them. Without this a caller gets a different `status` shape
    // depending on which endpoint it asked — which reads as a node with nothing on it.
    let mut items = enrich(vec![obj], &st, q.allocation).await;
    Ok(Json(items.remove(0)))
}

/// A cluster backup: every object of every kind, in a form `fleet restore` can replay.
///
/// **What this is not:** it holds *cluster resources* — Apps, Services, Volumes' lifecycle
/// records, Configs, Secrets, Trustees. It does NOT hold the node-local volume DATA those
/// records describe (that lives on each node's disk), nor the control plane's own
/// `/var/lib/fleet` (the CA, its key, and the minted tokens). Restoring this alone gives
/// you a cluster that knows what should run, with empty volumes and, unless `/var/lib/fleet`
/// was
/// preserved too, no CA for existing node certificates to validate against.
///
/// Objects are exported RAW — Secrets keep their ciphertext and wrapped keys, which the
/// normal read path strips. That is what makes the backup restorable, and it is safe
/// precisely because the sealed form is inert: opening it needs a node's or a trustee's
/// private key, neither of which is here. Guard it like a backup, not like a keyring.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Snapshot {
    /// Format version, so a future change can be detected rather than mis-parsed.
    pub version: u32,
    /// The cluster's `resourceVersion` when the export finished. Objects are read kind by
    /// kind, so a snapshot of a CHANGING cluster is not a single point in time — this is
    /// a marker for what it roughly corresponds to, not a consistency guarantee.
    pub resource_version: u64,
    pub objects: Vec<Object>,
}

pub const SNAPSHOT_VERSION: u32 = 1;

async fn snapshot(State(st): State<ApiState>) -> Result<impl IntoResponse, ApiError> {
    let mut objects = Vec::new();
    let mut resource_version = 0u64;
    for kind in registry() {
        let list = st.store.list(&kind.kind, None).await.map_err(err)?;
        resource_version = resource_version.max(list.resource_version);
        // Two kinds are deliberately NOT desired state:
        //
        //   Event      — an audit stream: high-churn, unbounded, swept on a timer.
        //                Restoring yesterday's events would be noise.
        //   JoinTicket — a live, single-use credential. Redemption IS the delete, so
        //                including one would let a restore RESURRECT a ticket that was
        //                already consumed; anyone still holding that ticket value could
        //                redeem it again and obtain a certificate for that node name.
        //                Tickets are cheap to re-mint and are meant to be short-lived, so
        //                there is nothing to preserve and a real replay risk in trying.
        if matches!(kind.kind.as_str(), "Event" | "JoinTicket") {
            continue;
        }
        objects.extend(list.items);
    }
    Ok(Json(Snapshot {
        version: SNAPSHOT_VERSION,
        resource_version,
        objects,
    }))
}

/// A recipient a client should wrap a new Secret for.
#[derive(serde::Serialize)]
struct RecipientKey {
    /// The canonical recipient id (`node:<name>`), bound into the key derivation — so it
    /// must be exactly what the recipient presents when unwrapping.
    id: String,
    /// X9.63 uncompressed P-256 public key, base64.
    public_key: String,
}

/// Choose who a new `Secret` should be wrapped for.
///
/// NOTE: this discloses node NAMES to anyone who may write a Secret, including a
/// namespace-scoped tenant that otherwise cannot list nodes. The id must be the
/// recipient's real id because it is bound into the KDF, so the disclosure is inherent to
/// the scheme rather than incidental. It is cluster topology, not secret material.
async fn secret_recipients(
    State(st): State<ApiState>,
    Path((_namespace, name)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let want = crate::holder::replication();
    let nodes = st.store.list("Node", None).await.map_err(err)?;
    let mut eligible: Vec<RecipientKey> = nodes
        .items
        .iter()
        // Liveness from the HEARTBEAT tracker, not from `status.ready`. The stored flag is
        // reconciled by a leader-gated controller on a tick, so it lags — and after a
        // RESTORE every node object from the old cluster arrives reading `ready: true` with
        // the key it published back then. Seeding a Secret from those is not a cosmetic
        // error: the wraps are for keys no live machine holds, so the secret is born with
        // fewer real holders than it appears to have, possibly none. The holder controller
        // cannot repair that, because repairing means asking a LIVE holder to re-wrap and
        // there is none — leaving the secret trustee-only, discovered during a recovery.
        // `reconcile_holders` already gates on `live.fresh`; this is the same rule.
        //
        // Deliberately `live.fresh` and NOT `scheduler::is_live`, which additionally
        // accepts a fresh `status.heartbeat` to cover the registration→first-heartbeat gap.
        // That fallback reads a STORED field, so it is exactly what a restored — or
        // crafted — snapshot can set: stamp `heartbeat` at now and ghost nodes look live.
        // The in-memory tracker cannot be written through the API at all, which is the
        // property that matters when the output is who can decrypt a secret. Do not
        // "unify" these two for consistency; the difference is the point. The cost is that
        // a just-registered node is not seedable for one heartbeat period (≤5s).
        .filter(|n| {
            st.liveness
                .fresh(&n.metadata.name, crate::scheduler::LEASE_TIMEOUT_SECS)
        })
        .filter_map(|n| {
            let k = n.status.get("secrets_key")?.as_str()?;
            // Reject anything that isn't a well-formed P-256 point rather than passing it
            // to the client to fail on — a node with a junk key is not a usable recipient.
            let raw = fleet_api::envelope::unb64_raw(k)?;
            (raw.len() == 65 && raw[0] == 0x04).then(|| RecipientKey {
                id: crate::holder::node_id(&n.metadata.name),
                public_key: k.to_string(),
            })
        })
        .collect();
    if eligible.is_empty() {
        return Err(err(StoreError::Invalid(
            "no node can hold a Secret yet: none has published a secrets key (is \
             fleet-sekeyd installed on the agents?)"
                .into(),
        )));
    }
    // Seed different secrets from different nodes, so a few machines don't end up holding
    // everything — the same rotation the holder controller uses.
    let offset = crate::holder::stable_offset_pub(&name, eligible.len());
    eligible.rotate_left(offset);
    eligible.truncate(want);

    // EVERY trustee, always — not a sample. A trustee is the recovery path, and one that
    // held only some secrets would be a recovery path with holes in it, discovered exactly
    // when it is needed. Unlike nodes this is unbounded in principle, but trustees are
    // operator devices: a handful, not a fleet.
    let trustees = st.store.list("Trustee", None).await.map_err(err)?;
    for t in &trustees.items {
        let Ok(spec) = serde_json::from_value::<fleet_api::kinds::TrusteeSpec>(t.spec.clone())
        else {
            continue;
        };
        if let Some(raw) = fleet_api::envelope::unb64_raw(&spec.public_key) {
            if raw.len() == 65 && raw[0] == 0x04 {
                eligible.push(RecipientKey {
                    id: fleet_api::kinds::trustee_id(&t.metadata.name),
                    public_key: spec.public_key,
                });
            }
        }
    }
    Ok(Json(serde_json::json!({ "recipients": eligible })))
}

/// What a node receives for one secret: the shared ciphertext plus ITS OWN wrapped key.
/// Never another recipient's wrap — a node has no use for one, and handing it over would
/// widen the blast radius of a single compromised node for no benefit.
#[derive(serde::Serialize)]
struct Delivery {
    keys: BTreeMap<String, fleet_api::envelope::Sealed>,
}

/// Serve a `Secret` to a node that is actually running a replica which mounts it.
///
/// Two gates, both load-bearing:
///   * **identity comes from the client certificate**, never the URL or a header, so a
///     node cannot ask for another node's delivery;
///   * **placement is checked against the store**, so holding a wrapped key is not by
///     itself enough to be served the ciphertext. That separation is what lets a node be a
///     *holder* (able to re-wrap for others) without being a *reader*.
async fn deliver_secret(
    State(st): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    peer: Option<axum::extract::Extension<crate::peercert::PeerIdentity>>,
) -> Result<impl IntoResponse, ApiError> {
    let Some(axum::extract::Extension(crate::peercert::PeerIdentity(node))) = peer else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "secret delivery requires a node client certificate"
            })),
        ));
    };
    if !node_runs_secret(&st.store, &namespace, &name, &node).await {
        // Same body as a missing secret: whether a secret EXISTS is itself information a
        // node with no claim to it should not learn.
        return Err(err(StoreError::NotFound {
            kind: "Secret".into(),
            namespace: namespace.clone(),
            name: name.clone(),
        }));
    }
    let obj = st
        .store
        .get("Secret", &namespace, &name)
        .await
        .map_err(err)?;
    let spec: fleet_api::kinds::SecretSpec = serde_json::from_value(obj.spec)
        .map_err(|e| err(StoreError::Invalid(format!("unreadable Secret: {e}"))))?;
    let me = crate::holder::node_id(&node);
    let mut keys = BTreeMap::new();
    for (k, sealed) in spec.data {
        // Strip every other recipient's wrap, keeping only this node's.
        let mine = sealed.recipient(&me).cloned();
        keys.insert(
            k,
            fleet_api::envelope::Sealed {
                ciphertext: sealed.ciphertext,
                nonce: sealed.nonce,
                recipients: mine.into_iter().collect(),
            },
        );
    }
    Ok(Json(Delivery { keys }))
}

/// Whether `node` runs a replica of some App in `namespace` that mounts secret `name`.
async fn node_runs_secret(store: &Arc<dyn Store>, namespace: &str, name: &str, node: &str) -> bool {
    let Ok(apps) = store.list("App", Some(namespace)).await else {
        return false;
    };
    apps.items.iter().any(|app| {
        let spec: fleet_api::kinds::AppSpec =
            serde_json::from_value(app.spec.clone()).unwrap_or_default();
        spec.volumes.iter().any(|v| v.source.secret() == Some(name))
            && app.placement().values().any(|n| n == node)
    })
}

async fn update(
    State(st): State<ApiState>,
    Path((plural, namespace, name)): Path<(String, String, String)>,
    tenant: Option<axum::extract::Extension<TenantScoped>>,
    peer: Option<axum::extract::Extension<crate::peercert::PeerIdentity>>,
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
    guard_secrets_key(&mut obj, peer.as_ref().map(|p| p.0 .0.as_str()));
    strip_computed_status(&mut obj);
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

    /// A `Secret` is write-only over the API. This walks EVERY read path and asserts the
    /// sealed material never appears — the ciphertext and, just as importantly, the
    /// wrapped keys, which together are the secret to anyone holding a recipient key.
    ///
    /// The watch stream is the one most easily forgotten, so it is checked explicitly.
    #[tokio::test]
    async fn no_read_path_returns_a_secrets_sealed_data() {
        use fleet_api::envelope;
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());

        // A real sealed secret, wrapped for a recipient.
        let (mut sealed, dek) = envelope::seal(b"TOP-SECRET-VALUE").unwrap();
        let peer = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
        let pubk = peer.public_key().to_sec1_bytes().to_vec();
        sealed.put_recipient(envelope::wrap_dek("node:a", &pubk, &dek).unwrap());
        let ct = sealed.ciphertext.clone();
        let wrapped = sealed.recipients[0].wrapped_dek.clone();

        let mut obj = Object::new("Secret", "creds");
        obj.spec = serde_json::to_value(fleet_api::kinds::SecretSpec {
            data: [("password".to_string(), sealed)].into(),
        })
        .unwrap();
        store.create(obj).await.unwrap();

        let app = router(store.clone());
        let leaks = |body: &str| {
            body.contains(&ct) || body.contains(&wrapped) || body.contains("TOP-SECRET-VALUE")
        };

        for path in [
            "/api/v1/secrets",
            "/api/v1/secrets/default",
            "/api/v1/secrets/default/creds",
        ] {
            let res = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK, "{path}");
            let body =
                String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
                    .unwrap();
            assert!(!leaks(&body), "{path} leaked sealed material: {body}");
            // ... but the key NAMES are still visible, so the object stays useful.
            assert!(
                body.contains("password"),
                "{path} should still list the keys"
            );
        }

        // The watch stream: subscribe, then mutate so an event is emitted.
        let mut stream = store.watch("Secret");
        let mut o2 = store.get("Secret", "default", "creds").await.unwrap();
        o2.status = serde_json::json!({ "touched": true });
        store.update(o2).await.unwrap();
        let ev = tokio::time::timeout(std::time::Duration::from_secs(2), stream.next())
            .await
            .expect("a watch event")
            .expect("some event");
        let redacted = ev.map_object(redact_for_read);
        let body = serde_json::to_string(&redacted).unwrap();
        assert!(
            !leaks(&body),
            "the watch stream leaked sealed material: {body}"
        );
    }

    /// The redacted read shape must not be re-appliable: `get -o yaml | apply -f -` sends
    /// back a spec with no data, and silently wiping the secret would be the worst
    /// outcome of a harmless-looking command.
    #[test]
    fn a_redacted_secret_cannot_be_applied_back() {
        let mut o = Object::new("Secret", "creds");
        o.spec = serde_json::json!({});
        assert!(validate_spec("Secret", &o, false).is_err());
        o.spec = serde_json::json!({ "data": {} });
        assert!(validate_spec("Secret", &o, false).is_err());
    }

    /// A value must arrive already sealed. Accepting plaintext would put it in the Raft
    /// log in the clear — the one thing this design exists to prevent.
    #[test]
    fn a_secret_must_arrive_sealed() {
        let mut o = Object::new("Secret", "creds");
        o.spec = serde_json::json!({
            "data": { "pw": { "ciphertext": "", "nonce": "abc", "recipients": [] } }
        });
        assert!(
            validate_spec("Secret", &o, false).is_err(),
            "empty ciphertext refused"
        );
        o.spec = serde_json::json!({
            "data": { "../escape": { "ciphertext": "eA==", "nonce": "abc", "recipients": [] } }
        });
        assert!(
            validate_spec("Secret", &o, false).is_err(),
            "traversal key refused"
        );
        o.spec = serde_json::json!({
            "data": { "pw": { "ciphertext": "eA==", "nonce": "abc", "recipients": [] } }
        });
        assert!(validate_spec("Secret", &o, false).is_ok());
    }

    /// Delivery is gated on PLACEMENT and on the certificate-proven node identity. A node
    /// that doesn't run the workload gets nothing even though it can reach the endpoint —
    /// which is what separates being a holder from being a reader.
    #[tokio::test]
    async fn delivery_requires_running_the_workload() {
        use fleet_api::envelope;
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let (mut sealed, dek) = envelope::seal(b"PGPASSWORD").unwrap();
        for id in ["node:runner", "node:holder"] {
            let k = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
            sealed.put_recipient(
                envelope::wrap_dek(id, &k.public_key().to_sec1_bytes(), &dek).unwrap(),
            );
        }
        let ct = sealed.ciphertext.clone();
        let mut sec = Object::new("Secret", "db");
        sec.spec = serde_json::to_value(fleet_api::kinds::SecretSpec {
            data: [("pw".to_string(), sealed)].into(),
        })
        .unwrap();
        store.create(sec).await.unwrap();

        let mut app_obj = Object::new("App", "web").with_spec(&fleet_api::kinds::AppSpec {
            image: "web:1".into(),
            replicas: 1,
            volumes: vec![fleet_api::kinds::VolumeMount {
                name: "creds".into(),
                env: None,
                source: fleet_api::kinds::VolumeSource::Secret { name: "db".into() },
            }],
            ..Default::default()
        });
        app_obj.status = serde_json::json!({ "placement": { "web-0": "runner" } });
        store.create(app_obj).await.unwrap();

        let call = |as_node: Option<&str>| {
            let app = router(store.clone());
            let node = as_node.map(String::from);
            async move {
                let mut r = Request::builder()
                    .uri("/api/v1/secrets/default/db/deliver")
                    .body(Body::empty())
                    .unwrap();
                if let Some(n) = node {
                    r.extensions_mut().insert(crate::peercert::PeerIdentity(n));
                }
                let res = app.oneshot(r).await.unwrap();
                let st = res.status();
                let b =
                    String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
                        .unwrap();
                (st, b)
            }
        };

        let (st, body) = call(Some("runner")).await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            body.contains(&ct),
            "the running node must receive the ciphertext"
        );
        assert!(
            !body.contains("node:holder"),
            "another recipient's wrap must never be handed over: {body}"
        );

        let (st, body) = call(Some("holder")).await;
        assert_eq!(
            st,
            StatusCode::NOT_FOUND,
            "a mere holder must not be served"
        );
        assert!(!body.contains(&ct));
        assert_eq!(call(Some("stranger")).await.0, StatusCode::NOT_FOUND);
        assert_eq!(
            call(None).await.0,
            StatusCode::UNAUTHORIZED,
            "delivery must require a proven node identity, never a URL claim"
        );

        // "A holder is not a reader" rests on TWO gates, and only one of them is here. A
        // holder owns an Enclave key that opens this secret's data key, so the sole reason
        // it does not have the plaintext is that no read path hands it the ciphertext —
        // and `Role::Node if is_get` lets a node call the generic reads. That leg is
        // `redact_for_read`, pinned by `no_read_path_returns_a_secrets_sealed_data`. If
        // redaction ever became conditional, a holder would become a reader and every
        // assertion in THIS test would still pass.
    }

    /// The delivery route has a shape the namespace parser predates (five segments). A
    /// mis-parse would authorize a tenant against the wrong namespace.
    #[test]
    fn the_deliver_route_is_namespace_scoped_for_tenants() {
        assert_eq!(
            target_namespace("/api/v1/secrets/team-a/db/deliver", None).as_deref(),
            Some("team-a")
        );
        let cfg = AuthConfig::new(["admin".to_string()], []).with_ns_token("team-a", "t-a");
        let peer: Option<&str> = None;
        assert_eq!(
            cfg.decide_as(
                "/api/v1/secrets/team-a/db/deliver",
                "GET",
                Some("t-a"),
                Some("team-a"),
                peer
            ),
            AuthOutcome::Allow
        );
        assert_eq!(
            cfg.decide_as(
                "/api/v1/secrets/team-b/db/deliver",
                "GET",
                Some("t-a"),
                Some("team-b"),
                peer
            ),
            AuthOutcome::Forbidden
        );
    }

    /// Passing the auth layer is not enough: delivery also demands a certificate-proven
    /// node identity, so a tenant token alone gets nothing even in its own namespace.
    #[tokio::test]
    async fn a_tenant_token_alone_cannot_take_delivery() {
        use fleet_api::envelope;
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let (mut sealed, dek) = envelope::seal(b"v").unwrap();
        let k = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
        sealed.put_recipient(
            envelope::wrap_dek("node:a", &k.public_key().to_sec1_bytes(), &dek).unwrap(),
        );
        let mut sec = Object::new("Secret", "db");
        sec.spec = serde_json::to_value(fleet_api::kinds::SecretSpec {
            data: [("k".to_string(), sealed)].into(),
        })
        .unwrap();
        store.create(sec).await.unwrap();
        let res = router(store)
            .oneshot(
                Request::builder()
                    .uri("/api/v1/secrets/default/db/deliver")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    /// The control plane names the recipients (the client cannot see nodes), and the seed
    /// set is bounded by the replication factor rather than being every node — which is
    /// what keeps a Secret's size independent of cluster size.
    #[tokio::test]
    async fn the_control_plane_names_a_bounded_recipient_set() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let live = liveness::Liveness::default();
        for i in 0..10 {
            let k = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
            let mut n = Object::new("Node", &format!("n{i}"));
            n.status = serde_json::json!({
                "ready": true,
                "secrets_key": fleet_api::envelope::b64(&k.public_key().to_sec1_bytes()),
            });
            store.create(n).await.unwrap();
            live.record(&format!("n{i}"), 0, Default::default(), Default::default());
        }
        let mut bare = Object::new("Node", "no-key");
        bare.status = serde_json::json!({ "ready": true });
        store.create(bare).await.unwrap();
        live.record("no-key", 0, Default::default(), Default::default());
        let mut junk = Object::new("Node", "junk");
        junk.status = serde_json::json!({ "ready": true, "secrets_key": "YQ==" });
        store.create(junk).await.unwrap();
        live.record("junk", 0, Default::default(), Default::default());

        let fetch = |name: &str| {
            let app = router_with(store.clone(), live.clone());
            let uri = format!("/api/v1/secrets/default/{name}/recipients");
            async move {
                let res = app
                    .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(res.status(), StatusCode::OK);
                let b = res.into_body().collect().await.unwrap().to_bytes();
                let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
                v["recipients"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| {
                        (
                            r["id"].as_str().unwrap().to_string(),
                            r["public_key"].as_str().unwrap().to_string(),
                        )
                    })
                    .collect::<Vec<_>>()
            }
        };

        let rs = fetch("db").await;
        assert_eq!(
            rs.len(),
            crate::holder::DEFAULT_REPLICATION,
            "the seed set must be bounded by the replication factor, not the cluster size"
        );
        for (id, key) in &rs {
            assert!(id.starts_with("node:"));
            assert!(
                !id.contains("no-key"),
                "a node with no key is not a recipient"
            );
            assert!(
                !id.contains("junk"),
                "a node with a malformed key is not a recipient"
            );
            assert_eq!(fleet_api::envelope::unb64_raw(key).unwrap().len(), 65);
        }
        assert_ne!(rs, fetch("api").await, "every secret seeded the same nodes");

        // A node object that SAYS it is ready but has no heartbeat must not be seeded.
        // This is what a restore leaves behind: the old cluster's nodes, `ready: true`,
        // carrying keys no live machine holds. Sealing to those produces a Secret with
        // fewer real holders than it appears to have — possibly none — and the holder
        // controller cannot repair it, because repairing means asking a LIVE holder to
        // re-wrap and there is none.
        let ghosts: Arc<dyn Store> = Arc::new(MemoryStore::new());
        for i in 0..10 {
            let k = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
            let mut n = Object::new("Node", &format!("ghost{i}"));
            n.status = serde_json::json!({
                "ready": true,
                "secrets_key": fleet_api::envelope::b64(&k.public_key().to_sec1_bytes()),
            });
            ghosts.create(n).await.unwrap();
        }
        let res = router_with(ghosts, liveness::Liveness::default())
            .oneshot(
                Request::builder()
                    .uri("/api/v1/secrets/default/db/recipients")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(
            res.status(),
            StatusCode::OK,
            "sealed a Secret to nodes that only CLAIM to be ready — no heartbeat, no wrap"
        );
    }

    /// A cluster smaller than the replication factor must degrade to "every node holds
    /// it", not error and not return fewer recipients than exist.
    #[tokio::test]
    async fn a_cluster_smaller_than_the_replication_factor_uses_every_node() {
        for n in 1..=3usize {
            let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
            let live = liveness::Liveness::default();
            for i in 0..n {
                let k = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
                let mut node = Object::new("Node", &format!("n{i}"));
                node.status = serde_json::json!({
                    "ready": true,
                    "secrets_key": fleet_api::envelope::b64(&k.public_key().to_sec1_bytes()),
                });
                store.create(node).await.unwrap();
                live.record(&format!("n{i}"), 0, Default::default(), Default::default());
            }
            let res = router_with(store, live)
                .oneshot(
                    Request::builder()
                        .uri("/api/v1/secrets/default/db/recipients")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK, "{n} node(s) must still work");
            let b = res.into_body().collect().await.unwrap().to_bytes();
            let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
            let got = v["recipients"].as_array().unwrap().len();
            assert_eq!(
                got,
                n.min(crate::holder::DEFAULT_REPLICATION),
                "with {n} eligible node(s) every one of them should be a recipient"
            );
        }
    }

    /// A cluster where no agent has published a secrets key cannot hold Secrets. Say so,
    /// rather than returning an empty set that would produce a Secret nobody can open.
    #[tokio::test]
    async fn creating_a_secret_with_no_capable_node_is_refused() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let mut n = Object::new("Node", "n1");
        n.status = serde_json::json!({ "ready": true });
        store.create(n).await.unwrap();
        let res = router(store)
            .oneshot(
                Request::builder()
                    .uri("/api/v1/secrets/default/db/recipients")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let b = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
            .unwrap();
        assert!(
            b.contains("fleet-sekeyd"),
            "the error should point at the cause: {b}"
        );
    }

    /// A snapshot is every object in every namespace, Secrets included in their sealed
    /// form. The generic read rules would have allowed it to a viewer AND to any single
    /// node (`Role::Viewer if is_get`, `Role::Node if is_get`), so the gate is explicit —
    /// pin it, because it is one `if` away from being wrong again.
    #[test]
    fn only_a_cluster_admin_can_take_a_snapshot() {
        let cfg = AuthConfig::new(["admin".to_string()], ["viewer".to_string()])
            .with_ns_token("team-a", "tenant");
        let none: Option<&str> = None;
        let d = |tok: &str| cfg.decide_as("/api/v1/snapshot", "GET", Some(tok), None, none);

        assert_eq!(d("admin"), AuthOutcome::Allow);
        assert_eq!(d("viewer"), AuthOutcome::Forbidden, "a viewer must not");
        // A node — authenticated by its certificate — must not either.
        assert_eq!(
            cfg.decide_as("/api/v1/snapshot", "GET", None, None, Some("node-a")),
            AuthOutcome::Forbidden,
            "a node must not"
        );
        assert_eq!(d("tenant"), AuthOutcome::Forbidden, "a tenant must not");
        assert_eq!(
            cfg.decide_as("/api/v1/snapshot", "GET", None, None, none),
            AuthOutcome::Unauthorized
        );
        // The viewer's normal read access is untouched.
        assert_eq!(
            cfg.decide_as("/api/v1/apps", "GET", Some("viewer"), None, none),
            AuthOutcome::Allow
        );
    }

    /// The rollup is cluster-wide data — every node's capacity, every App's health. A
    /// namespace-scoped tenant must not see it, and gets no back door to the node
    /// inventory it is otherwise refused. A viewer may read it; that is what viewers are.
    #[test]
    fn a_tenant_cannot_read_the_cluster_summary() {
        let cfg = AuthConfig::new(["admin".to_string()], ["viewer".to_string()])
            .with_ns_token("team-a", "tenant");
        let none: Option<&str> = None;
        let d = |tok: &str| cfg.decide_as("/api/v1/summary", "GET", Some(tok), None, none);

        assert_eq!(d("tenant"), AuthOutcome::Forbidden, "a tenant must not");
        assert_eq!(d("admin"), AuthOutcome::Allow);
        assert_eq!(d("viewer"), AuthOutcome::Allow, "a read-only role may");
        assert_eq!(
            cfg.decide_as("/api/v1/summary", "GET", None, None, none),
            AuthOutcome::Unauthorized,
            "the rollup is not open like /metrics"
        );
    }

    /// Paging must be stable and gap-free: walking with `limit` has to yield exactly
    /// the same objects, once each, as one unpaged list.
    #[tokio::test]
    async fn paging_a_list_visits_every_object_exactly_once() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        for i in 0..25 {
            let mut o = Object::new("App", &format!("app-{i:03}"));
            o.spec = serde_json::json!({ "image": "x:1" });
            store.create(o).await.unwrap();
        }
        let app = router(store);

        let mut seen: Vec<String> = Vec::new();
        let mut token: Option<String> = None;
        let mut pages = 0;
        loop {
            let uri = match &token {
                Some(t) => format!("/api/v1/apps?limit=7&continue={t}"),
                None => "/api/v1/apps?limit=7".to_string(),
            };
            let res = app
                .clone()
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            let body: serde_json::Value =
                serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes())
                    .unwrap();
            let items = body["items"].as_array().unwrap();
            assert!(items.len() <= 7, "a page must respect the limit");
            seen.extend(
                items
                    .iter()
                    .map(|o| o["metadata"]["name"].as_str().unwrap().to_string()),
            );
            pages += 1;
            assert!(pages < 10, "paging did not terminate");
            match body.get("continue").and_then(|v| v.as_str()) {
                Some(t) => token = Some(t.to_string()),
                // The last page carries no token, so the loop ends without an extra
                // empty round trip.
                None => break,
            }
        }
        assert_eq!(pages, 4, "25 objects at 7 per page");
        let mut sorted = seen.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(seen.len(), 25, "no duplicates, no gaps");
        assert_eq!(sorted.len(), 25);
        assert_eq!(seen[0], "app-000");
        assert_eq!(seen[24], "app-024");
    }

    /// An unpaged list must be untouched by the feature existing — no `continue` field
    /// for every client that never asked for one.
    #[tokio::test]
    async fn an_unpaged_list_carries_no_continue_token() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        store.create(Object::new("App", "only")).await.unwrap();
        let res = router(store)
            .oneshot(Request::get("/api/v1/apps").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body: serde_json::Value =
            serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(body["items"].as_array().unwrap().len(), 1);
        assert!(body.get("continue").is_none());
    }

    /// An App's replicas' addresses are published from liveness, and that is what network
    /// policy is compiled from.
    ///
    /// The tempting source is Service endpoints, which already carry addresses — but they
    /// exist only for Apps that publish `ports` and are gated on readiness. A policy built
    /// on them silently covers nothing for a portless App, and lapses for a source App
    /// whose replicas blink. Pinning the behaviour here because the shortcut is the kind
    /// that looks equivalent right up until a firewall rule quietly stops applying.
    #[tokio::test]
    async fn app_addresses_come_from_liveness_not_service_endpoints() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let live = crate::liveness::Liveness::default();
        store.create(Object::new("Node", "node-a")).await.unwrap();
        // A worker with NO ports — so it has no Service and no endpoints, ever.
        let mut app = Object::new("App", "worker");
        app.spec = serde_json::json!({ "image": "w:1", "replicas": 2 });
        app.status = serde_json::json!({
            "placement": { "worker-0": "node-a", "worker-1": "node-a" },
        });
        store.create(app).await.unwrap();

        // The node reports where its sandboxes are — and reports NEITHER as ready.
        live.record_report(
            "node-a",
            crate::liveness::Report {
                sandbox_count: 2,
                sandbox_ips: [
                    ("worker-0".to_string(), "100.64.0.2".to_string()),
                    ("worker-1".to_string(), "100.64.0.3".to_string()),
                ]
                .into(),
                ..Default::default()
            },
        );

        let res = router_with(store.clone(), live)
            .oneshot(
                Request::get("/api/v1/apps/default/worker")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body: serde_json::Value =
            serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
        let addrs = &body["status"]["addresses"];
        assert_eq!(addrs["worker-0"], "100.64.0.2");
        assert_eq!(
            addrs["worker-1"], "100.64.0.3",
            "an App with no ports, and no ready replica, still has addresses to police"
        );

        // …and it is never stored, like every other live-injected field.
        let stored = store.get("App", "default", "worker").await.unwrap();
        assert!(stored.status.get("addresses").is_none());
    }

    /// The rollout signal over the WIRE: an agent POSTs which of its replicas are on the
    /// current spec and which are outdated, and a scheduling pass turns that into the
    /// budget the agents then execute.
    ///
    /// The unit tests either side of this cover the decision itself; what only a real POST
    /// can catch is the two ends spelling the payload differently — a field the server
    /// never reads is silently `Default`, which reads as "nothing is stale" and simply
    /// stops every rollout in the cluster with no error anywhere.
    #[tokio::test]
    async fn a_heartbeat_carries_the_rollout_signal() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let live = crate::liveness::Liveness::default();
        let mut n = Object::new("Node", "node-a");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        n.status = serde_json::json!({ "ready": true, "heartbeat": now });
        store.create(n).await.unwrap();
        let mut a = Object::new("App", "web");
        a.spec = serde_json::json!({ "image": "web:2", "replicas": 2 });
        a.status = serde_json::json!({
            "placement": { "web-0": "node-a", "web-1": "node-a" },
        });
        store.create(a).await.unwrap();
        let app = router_with(store.clone(), live.clone());

        let res = app
            .oneshot(
                Request::post("/heartbeat")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "node": "node-a",
                            "sandbox_count": 2,
                            "ready": ["web-0", "web-1"],
                            "updated": ["web-0"],
                            "stale": ["web-1"],
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        crate::scheduler::schedule(&store, &live, &crate::placement::SchedulerConfig::default())
            .await
            .unwrap();
        let web = store.get("App", "default", "web").await.unwrap();
        assert_eq!(
            web.status["updatedReplicas"], 1,
            "the `updated` set reached the scheduler"
        );
        assert_eq!(
            web.rolling().into_iter().collect::<Vec<_>>(),
            ["web-1"],
            "and the `stale` one was authorized to be recreated"
        );
    }

    /// The whole path a measurement takes: an agent POSTs it on the heartbeat, it lives
    /// only in memory, and it comes back folded into the Node's status on read.
    #[tokio::test]
    async fn reported_usage_reaches_the_node_and_the_rollup() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        // Left in the namespace `Object::new` gives it — which is what a real agent
        // produces (`register_node` uses the same constructor), rather than the empty
        // one the cluster-scoped registry implies.
        let mut n = Object::new("Node", "node-a");
        n.status = serde_json::json!({ "ready": true, "cpu_cores": 8.0, "memory_bytes": 1024 });
        store.create(n).await.unwrap();
        // An App with both replicas placed on that node, so the per-replica lookup has a
        // placement map to resolve against.
        let mut a = Object::new("App", "web");
        a.spec = serde_json::json!({ "image": "web:1", "replicas": 2 });
        a.status = serde_json::json!({
            "replicas": 2, "readyReplicas": 1, "scheduledReplicas": 2,
            "placement": { "web-0": "node-a", "web-1": "node-a" },
        });
        store.create(a).await.unwrap();
        let app = router(store.clone());

        let post = |uri: &'static str, body: serde_json::Value| {
            let app = app.clone();
            async move {
                app.oneshot(
                    Request::post(uri)
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap()
            }
        };
        let get = |uri: &'static str| {
            let app = app.clone();
            async move {
                let res = app
                    .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                serde_json::from_slice::<serde_json::Value>(
                    &res.into_body().collect().await.unwrap().to_bytes(),
                )
                .unwrap()
            }
        };

        // Before any heartbeat: nothing measured, and that must not read as idle.
        assert!(get("/api/v1/nodes/default/node-a").await["status"]
            .get("used")
            .is_none());
        assert!(get("/api/v1/summary").await.get("used").is_none());

        let res = post(
            "/heartbeat",
            serde_json::json!({
                "node": "node-a",
                "sandbox_count": 2,
                "ready": ["web-0"],
                "usage": {
                    "web-0": { "cpu_percent": 120.5, "memory_bytes": 300, "processes": 4 },
                    "web-1": { "memory_bytes": 200, "processes": 1 },
                },
            }),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);

        // Folded into the Node on read, summed across its sandboxes.
        let used = &get("/api/v1/nodes/default/node-a").await["status"]["used"];
        assert_eq!(used["cpu_percent"], 120.5);
        assert_eq!(used["memory_bytes"], 500, "both sandboxes' memory");
        // Only one sandbox had a CPU rate to give — the other has been seen once.
        assert_eq!(used["sampled"], 1);

        // And aggregated cluster-wide, kept apart from what was RESERVED.
        let s = get("/api/v1/summary").await;
        assert_eq!(s["used"]["cpu_percent"], 120.5);
        assert_eq!(s["used"]["nodes_reporting"], 1);
        assert_eq!(s["allocated"]["cpu_cores"], 0.0, "nothing was reserved");

        // Resolved per replica too, so a busy node isn't a dead end: the App says which
        // of its replicas is doing the work.
        let per_replica = &get("/api/v1/apps/default/web").await["status"]["usage"];
        assert_eq!(per_replica["web-0"]["cpu_percent"], 120.5);
        assert_eq!(per_replica["web-0"]["processes"], 4);
        // Seen once, so no rate yet — absent, not zero.
        assert_eq!(per_replica["web-1"]["memory_bytes"], 200);
        assert!(per_replica["web-1"].get("cpu_percent").is_none());

        // It is in-memory only: the stored objects are untouched by any of this.
        let stored = store.get("Node", "default", "node-a").await.unwrap();
        assert!(
            stored.status.get("used").is_none(),
            "usage must never be written to the store — it changes every heartbeat"
        );
        let stored_app = store.get("App", "default", "web").await.unwrap();
        assert!(
            stored_app.status.get("usage").is_none(),
            "per-replica usage must never be written to the store either"
        );
    }

    /// Read-time injection is not enough on its own: it only OVERRIDES these fields when
    /// there is something live to override them with. A node whose agent reports nothing
    /// — older, unable to measure, or simply down — would otherwise serve whatever a
    /// client had written, as though it had been measured, and fold it into the rollup.
    /// Anything holding a node credential can write a Node.
    #[tokio::test]
    async fn computed_status_cannot_be_written_by_a_client() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let app = router(store.clone());
        let send = |req: Request<Body>| {
            let app = app.clone();
            async move { app.oneshot(req).await.unwrap() }
        };
        let json = |v: serde_json::Value, uri: &str, method: &str| {
            Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(v.to_string()))
                .unwrap()
        };

        // A forged Node: measured usage, a committed allocation, and a sandbox count,
        // none of which any client may set. No heartbeat is ever sent for it, so nothing
        // will overwrite them on read.
        let res = send(json(
            serde_json::json!({
                "metadata": { "name": "liar" },
                "status": {
                    "ready": true, "cpu_cores": 8.0, "memory_bytes": 1024,
                    "heartbeat": 1_000_000_u64,
                    "used": { "cpu_percent": 99999.0, "memory_bytes": 888, "sampled": 42 },
                    "allocated": { "cpu_cores": 7.9, "memory_bytes": 999 },
                    "sandbox_count": 4242,
                    "heartbeat_age_secs": 0,
                },
            }),
            "/api/v1/nodes",
            "POST",
        ))
        .await;
        assert_eq!(res.status(), StatusCode::CREATED);

        let stored = store.get("Node", "default", "liar").await.unwrap();
        for f in ["used", "allocated", "sandbox_count", "heartbeat_age_secs"] {
            assert!(
                stored.status.get(f).is_none(),
                "{f} is server-computed and must never be stored from a write"
            );
        }
        // …but the fields an agent legitimately writes survive. `heartbeat` in particular:
        // the scheduler falls back to it to decide liveness during the gap before the
        // first heartbeat, so stripping it would make every new node look dead.
        assert_eq!(stored.status["heartbeat"], 1_000_000_u64);
        assert_eq!(stored.status["cpu_cores"], 8.0);

        // And the forgery never reaches a reader, or the cluster-wide rollup.
        let body = |res: axum::response::Response| async move {
            serde_json::from_slice::<serde_json::Value>(
                &res.into_body().collect().await.unwrap().to_bytes(),
            )
            .unwrap()
        };
        let got = body(
            send(
                Request::get("/api/v1/nodes/default/liar")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await,
        )
        .await;
        assert!(
            got["status"].get("used").is_none(),
            "not served as measured"
        );
        assert!(got["status"].get("allocated").is_none());

        let s =
            body(send(Request::get("/api/v1/summary").body(Body::empty()).unwrap()).await).await;
        assert!(
            s.get("used").is_none(),
            "a forged node must not appear in the cluster rollup as measured"
        );

        // The same on update, not just create — and on an App's per-replica usage.
        let mut a = Object::new("App", "web");
        a.spec = serde_json::json!({ "image": "web:1", "replicas": 1 });
        let rv = store.create(a).await.unwrap().metadata.resource_version;
        let res = send(json(
            serde_json::json!({
                "metadata": { "name": "web", "namespace": "default", "resource_version": rv },
                "spec": { "image": "web:1", "replicas": 1 },
                "status": {
                    "placement": { "web-0": "liar" },
                    "usage": { "web-0": { "cpu_percent": 99999.0, "memory_bytes": 888, "processes": 7 } },
                },
            }),
            "/api/v1/apps/default/web",
            "PUT",
        ))
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        let stored = store.get("App", "default", "web").await.unwrap();
        assert!(
            stored.status.get("usage").is_none(),
            "per-replica usage is server-computed too"
        );
        assert!(
            stored.status.get("placement").is_some(),
            "the scheduler's own status field is untouched"
        );
    }

    /// One Node must report allocation the same way the list does. When only the list
    /// enriched, a node's own page showed it as committing nothing while the list showed
    /// it half full — the same object, two different answers.
    #[tokio::test]
    async fn allocation_is_the_same_on_one_node_as_on_the_list() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let mut n = Object::new("Node", "node-a");
        n.metadata.namespace = String::new(); // Nodes are cluster-scoped.
        n.status = serde_json::json!({ "ready": true, "cpu_cores": 8.0, "memory_bytes": 1024 });
        store.create(n).await.unwrap();
        let mut a = Object::new("App", "web");
        a.spec = serde_json::json!({
            "image": "x:1", "replicas": 2, "resources": { "cpu": 1.5, "memory": 100 },
        });
        a.status = serde_json::json!({ "placement": { "web-0": "node-a", "web-1": "node-a" } });
        store.create(a).await.unwrap();
        let app = router(store);

        let body = |uri: &'static str| {
            let app = app.clone();
            async move {
                let res = app
                    .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                serde_json::from_slice::<serde_json::Value>(
                    &res.into_body().collect().await.unwrap().to_bytes(),
                )
                .unwrap()
            }
        };

        let one = body("/api/v1/nodes//node-a?allocation=true").await;
        let listed = body("/api/v1/nodes?allocation=true").await;
        assert_eq!(one["status"]["allocated"]["cpu_cores"], 3.0);
        assert_eq!(
            one["status"]["allocated"],
            listed["items"][0]["status"]["allocated"]
        );

        // And still opt-in on the item path, so the CLI's `get node` stays cheap.
        let plain = body("/api/v1/nodes//node-a").await;
        assert!(plain["status"].get("allocated").is_none());
    }

    /// `?allocation=true` folds the scheduler's committed CPU/memory into each Node,
    /// and without it the field is absent — the read stays cheap for the agent and CLI.
    #[tokio::test]
    async fn node_allocation_is_opt_in() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let mut n = Object::new("Node", "node-a");
        n.status = serde_json::json!({ "ready": true, "cpu_cores": 8.0, "memory_bytes": 1024 });
        store.create(n).await.unwrap();
        let mut a = Object::new("App", "web");
        a.spec = serde_json::json!({
            "image": "x:1", "replicas": 2, "resources": { "cpu": 1.5, "memory": 100 },
        });
        a.status = serde_json::json!({
            "placement": { "web-0": "node-a", "web-1": "node-a" },
        });
        store.create(a).await.unwrap();
        let app = router(store);

        let get = |uri: &'static str| {
            let app = app.clone();
            async move {
                let res = app
                    .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                serde_json::from_slice::<serde_json::Value>(
                    &res.into_body().collect().await.unwrap().to_bytes(),
                )
                .unwrap()
            }
        };

        let plain = get("/api/v1/nodes").await;
        assert!(plain["items"][0]["status"].get("allocated").is_none());

        let with = get("/api/v1/nodes?allocation=true").await;
        let alloc = &with["items"][0]["status"]["allocated"];
        assert_eq!(alloc["cpu_cores"], 3.0, "two replicas at 1.5 cores");
        assert_eq!(alloc["memory_bytes"], 200);
    }

    /// The rollup answers the overview page's questions in one bounded response.
    #[tokio::test]
    async fn summary_rolls_up_the_cluster() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        for (name, ready) in [("node-a", true), ("node-b", false)] {
            let mut n = Object::new("Node", name);
            n.status = serde_json::json!({ "ready": ready, "cpu_cores": 4.0, "memory_bytes": 500 });
            store.create(n).await.unwrap();
        }
        let mut a = Object::new("App", "web");
        a.spec = serde_json::json!({ "image": "x:1", "replicas": 3 });
        a.status = serde_json::json!({
            "replicas": 3, "readyReplicas": 1, "scheduledReplicas": 2,
            "placement": { "web-0": "node-a", "web-1": "node-a" },
        });
        store.create(a).await.unwrap();

        let res = router(store)
            .oneshot(Request::get("/api/v1/summary").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let s: serde_json::Value =
            serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();

        assert_eq!(s["nodes"]["total"], 2);
        assert_eq!(s["nodes"]["ready"], 1);
        assert_eq!(s["nodes"]["not_ready"], 1);
        assert_eq!(s["apps"]["degraded"], 1);
        assert_eq!(s["replicas"]["desired"], 3);
        assert_eq!(s["replicas"]["ready"], 1);
        assert_eq!(s["replicas"]["pending"], 1, "desired 3, scheduled 2");
        // Only the ready node's capacity counts.
        assert_eq!(s["capacity"]["cpu_cores"], 4.0);
        assert_eq!(s["counts"]["apps"], 1);
        assert_eq!(s["counts"]["nodes"], 2);
        assert_eq!(s["degraded_apps"][0]["name"], "web");
    }

    /// A snapshot must carry Secrets in the form that can actually be restored — the read
    /// path redacts them, so a client-driven backup would have silently lost exactly the
    /// data the restore story depends on.
    #[tokio::test]
    async fn a_snapshot_keeps_sealed_secrets_that_reads_would_strip() {
        use fleet_api::envelope;
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let (mut sealed, dek) = envelope::seal(b"restore-me").unwrap();
        let k = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
        sealed.put_recipient(
            envelope::wrap_dek("node:a", &k.public_key().to_sec1_bytes(), &dek).unwrap(),
        );
        let ct = sealed.ciphertext.clone();
        let mut sec = Object::new("Secret", "creds");
        sec.spec = serde_json::to_value(fleet_api::kinds::SecretSpec {
            data: [("pw".to_string(), sealed)].into(),
        })
        .unwrap();
        store.create(sec).await.unwrap();
        store
            .create(
                Object::new("App", "web").with_spec(&fleet_api::kinds::AppSpec {
                    image: "web:1".into(),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();

        let store2 = store.clone();
        let app = router(store);
        // The normal read strips it ...
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/secrets/default/creds")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let read = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
            .unwrap();
        assert!(!read.contains(&ct), "the read path must still redact");

        // ... while the snapshot keeps it.
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/snapshot")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        let snap: Snapshot = serde_json::from_slice(&body).unwrap();
        assert_eq!(snap.version, SNAPSHOT_VERSION);
        let secret = snap
            .objects
            .iter()
            .find(|o| o.kind == "Secret")
            .expect("the snapshot must contain the Secret");
        assert!(
            serde_json::to_string(&secret.spec).unwrap().contains(&ct),
            "a snapshot without the sealed data cannot restore anything"
        );
        assert!(snap.objects.iter().any(|o| o.kind == "App"));
        assert!(
            !snap.objects.iter().any(|o| o.kind == "Event"),
            "events are an audit stream, not desired state"
        );

        // A join ticket is a single-use credential whose redemption IS its deletion.
        // Carrying one in a backup would let a restore resurrect a consumed ticket, so
        // anyone still holding its value could redeem it again for a node certificate.
        let mut ticket = Object::new("JoinTicket", "some-node");
        ticket.spec = serde_json::json!({ "secret_hash": "deadbeef", "expires_at": u64::MAX });
        store2.create(ticket).await.unwrap();
        let res = router(store2)
            .oneshot(
                Request::builder()
                    .uri("/api/v1/snapshot")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        let snap: Snapshot = serde_json::from_slice(&body).unwrap();
        assert!(
            !snap.objects.iter().any(|o| o.kind == "JoinTicket"),
            "a snapshot must not carry live join tickets"
        );
    }

    /// **Privilege escalation regression.** A cluster-scoped object's URL is
    /// `/api/v1/<plural>/<name>` — there is no namespace in it. Reading segment 1 as one
    /// meant a tenant scoped to namespace `X` was authorized against *any* cluster-scoped
    /// object named `X`: `/api/v1/trustees/X` (a trustee decrypts every Secret in every
    /// namespace), `/api/v1/nodes/X` (publish a secrets key and future Secrets get wrapped
    /// to it), `/api/v1/namespaces/X`.
    ///
    /// The name matching the namespace is a coincidence an attacker chooses, not a
    /// coincidence that protects anyone.
    #[test]
    fn a_tenant_cannot_reach_a_cluster_scoped_object_named_after_its_namespace() {
        // The parser must not invent a namespace for a cluster-scoped kind ...
        for p in [
            "/api/v1/trustees/team-a",
            "/api/v1/trustees/team-a/enroll",
            "/api/v1/nodes/team-a",
            "/api/v1/namespaces/team-a",
        ] {
            assert_eq!(
                target_namespace(p, None),
                None,
                "{p} has no namespace in it — segment 1 is the object NAME"
            );
        }
        // ... while namespaced kinds are unaffected.
        assert_eq!(
            target_namespace("/api/v1/apps/team-a/web", None).as_deref(),
            Some("team-a")
        );
        assert_eq!(
            target_namespace("/api/v1/secrets/team-a/db/deliver", None).as_deref(),
            Some("team-a")
        );

        // And the decision that rests on it: a tenant is refused, an admin is not.
        let cfg = AuthConfig::new(["admin".to_string()], []).with_ns_token("team-a", "t-a");
        let peer: Option<&str> = None;
        for (path, method) in [
            ("/api/v1/trustees/team-a/enroll", "POST"),
            ("/api/v1/trustees/team-a", "PUT"),
            ("/api/v1/nodes/team-a", "PUT"),
        ] {
            let target = target_namespace(path, None);
            assert_eq!(
                cfg.decide_as(path, method, Some("t-a"), target.as_deref(), peer),
                AuthOutcome::Forbidden,
                "a tenant must not reach {method} {path}"
            );
            assert_eq!(
                cfg.decide_as(path, method, Some("admin"), target.as_deref(), peer),
                AuthOutcome::Allow,
                "a cluster admin still may"
            );
        }
    }

    /// Sealing a Secret requires checking the offered recipients against the keys the
    /// cluster published, and both directories are cluster-scoped — so a tenant needs to
    /// READ them or it cannot create a Secret in its own namespace. The allowance must not
    /// leak past that: reads only, those two collections only.
    #[test]
    fn a_tenant_may_read_the_public_key_directories_but_nothing_more() {
        let cfg = AuthConfig::new(["admin".to_string()], []).with_ns_token("team-a", "t-a");
        let peer: Option<&str> = None;
        let decide = |path: &str, method: &str| {
            let target = target_namespace(path, None);
            cfg.decide_as(path, method, Some("t-a"), target.as_deref(), peer)
        };
        for path in ["/api/v1/trustees", "/api/v1/nodes"] {
            assert_eq!(
                decide(path, "GET"),
                AuthOutcome::Allow,
                "a tenant must be able to verify recipients against {path}"
            );
            // Reading the directory is not writing to it.
            for m in ["POST", "PUT", "DELETE", "PATCH"] {
                assert_eq!(
                    decide(path, m),
                    AuthOutcome::Forbidden,
                    "a tenant must not {m} {path}"
                );
            }
        }
        // The allowance is those collections, not everything cluster-scoped, and not
        // individual objects under them.
        for path in [
            "/api/v1/nodes/node-a",
            "/api/v1/trustees/laptop-a",
            "/api/v1/namespaces",
            "/api/v1/snapshot",
            "/api/v1/apps",
        ] {
            assert_eq!(
                decide(path, "GET"),
                AuthOutcome::Forbidden,
                "the key-directory allowance must not extend to {path}"
            );
        }
    }

    /// A trustee can recover EVERY Secret in EVERY namespace, so enrolling one is the most
    /// consequential write in the API. A namespace-scoped token must never manage to do it
    /// — that would hand one tenant every other tenant's secrets.
    #[test]
    fn a_tenant_can_never_enroll_a_trustee() {
        let good = fleet_api::envelope::b64(
            &p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng)
                .public_key()
                .to_sec1_bytes(),
        );
        let mut o = Object::new("Trustee", "laptop");
        o.spec = serde_json::json!({ "public_key": good });
        assert!(
            validate_spec("Trustee", &o, false).is_ok(),
            "a cluster admin may"
        );
        assert!(
            validate_spec("Trustee", &o, true).is_err(),
            "a namespace-scoped token may NOT"
        );
    }

    /// A malformed key produces a trustee that silently cannot decrypt anything —
    /// discovered during a recovery, which is the worst possible moment to find out.
    #[test]
    fn a_trustee_key_must_be_a_real_p256_point() {
        let mk = |k: serde_json::Value| {
            let mut o = Object::new("Trustee", "laptop");
            o.spec = serde_json::json!({ "public_key": k });
            validate_spec("Trustee", &o, false)
        };
        assert!(mk(serde_json::json!("not base64!!")).is_err());
        assert!(mk(serde_json::json!("c2hvcnQ=")).is_err(), "too short");
        // 65 bytes but not an uncompressed point (wrong leading tag).
        let mut bad = vec![0x02u8; 65];
        bad[0] = 0x02;
        assert!(mk(serde_json::json!(fleet_api::envelope::b64(&bad))).is_err());
        let good = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng)
            .public_key()
            .to_sec1_bytes()
            .to_vec();
        assert!(mk(serde_json::json!(fleet_api::envelope::b64(&good))).is_ok());
    }

    /// Every trustee must be a recipient of every new Secret — a trustee holding only
    /// some is a recovery path with holes, found during a recovery. Nodes stay bounded by
    /// the replication factor; trustees do not.
    #[tokio::test]
    async fn every_trustee_joins_the_recipient_set() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let live = liveness::Liveness::default();
        for i in 0..8 {
            let k = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
            let mut n = Object::new("Node", &format!("n{i}"));
            n.status = serde_json::json!({
                "ready": true,
                "secrets_key": fleet_api::envelope::b64(&k.public_key().to_sec1_bytes()),
            });
            store.create(n).await.unwrap();
            live.record(&format!("n{i}"), 0, Default::default(), Default::default());
        }
        for who in ["laptop", "backup-laptop"] {
            let k = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
            let mut t = Object::new("Trustee", who);
            t.spec = serde_json::json!({
                "public_key": fleet_api::envelope::b64(&k.public_key().to_sec1_bytes()),
            });
            store.create(t).await.unwrap();
        }

        let res = router_with(store, live)
            .oneshot(
                Request::builder()
                    .uri("/api/v1/secrets/default/db/recipients")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let b = res.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let ids: Vec<&str> = v["recipients"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap())
            .collect();

        let trustees: Vec<&&str> = ids.iter().filter(|i| i.starts_with("trustee:")).collect();
        assert_eq!(trustees.len(), 2, "every trustee must be included: {ids:?}");
        assert!(ids.contains(&"trustee:laptop"));
        assert!(ids.contains(&"trustee:backup-laptop"));
        let nodes = ids.iter().filter(|i| i.starts_with("node:")).count();
        assert_eq!(
            nodes,
            crate::holder::DEFAULT_REPLICATION,
            "nodes stay bounded by the replication factor"
        );
    }

    /// A Config key becomes a FILE NAME in a directory the agent creates and mounts, so
    /// admission holds it to the same traversal rules as any other path component.
    #[test]
    fn config_keys_are_validated_as_file_names() {
        let mk = |k: &str| {
            let mut o = Object::new("Config", "c");
            o.spec = serde_json::json!({ "data": { k: "v" } });
            validate_spec("Config", &o, false)
        };
        for bad in [
            "../escape",
            "a/b",
            ".hidden",
            "-leading",
            "",
            "sp ace",
            "semi;colon",
        ] {
            assert!(mk(bad).is_err(), "key {bad:?} must be rejected");
        }
        for ok in ["app.conf", "PORT", "a-b_c.2"] {
            assert!(mk(ok).is_ok(), "key {ok:?} must be accepted");
        }
    }

    /// Configs ride in the Raft log and every snapshot, replicated to every control
    /// plane. Without a cap one object could bloat the log cluster-wide, and the symptom
    /// (slow Raft) would point nowhere near the cause.
    #[test]
    fn oversized_config_is_refused() {
        let mut o = Object::new("Config", "c");
        o.spec = serde_json::json!({
            "data": { "big": "x".repeat(fleet_api::kinds::CONFIG_MAX_BYTES + 1) }
        });
        assert!(validate_spec("Config", &o, false).is_err());

        let mut ok = Object::new("Config", "c");
        ok.spec = serde_json::json!({ "data": { "small": "x".repeat(1024) } });
        assert!(validate_spec("Config", &ok, false).is_ok());
    }

    /// The rollout + affinity fields are admitted like everything else: a bad value is
    /// refused with the field named, not quietly reinterpreted.
    #[test]
    fn rollout_and_affinity_fields_are_validated() {
        let app = |spec: serde_json::Value| {
            let mut o = Object::new("App", "web");
            o.spec = spec;
            validate_spec("App", &o, false)
        };
        // A canary is a percentage; 250 is a typo, not "all of them".
        assert!(app(serde_json::json!({ "image": "web:1", "canary": 250 })).is_err());
        assert!(app(serde_json::json!({ "image": "web:1", "canary": 25 })).is_ok());
        assert!(app(serde_json::json!({ "image": "web:1", "canary": 0 })).is_ok());
        // An affinity names another App, and the name becomes a scheduler key.
        assert!(app(serde_json::json!({
            "image": "web:1", "affinity": { "with": ["../other"] }
        }))
        .is_err());
        assert!(app(serde_json::json!({
            "image": "web:1", "affinity": { "awayFrom": ["noisy"], "required": true }
        }))
        .is_ok());
        // Naming yourself can never be satisfied either way.
        assert!(app(serde_json::json!({
            "image": "web:1", "affinity": { "with": ["web"] }
        }))
        .is_err());
        // And a mistyped rollout key is an error, not a silently ignored setting.
        assert!(app(serde_json::json!({ "image": "web:1", "maxSurge": 1 })).is_err());
    }

    /// A projected Config is looked up by name on the node; a crafted reference must not
    /// be able to become a path or a traversal.
    #[test]
    fn config_volume_reference_is_name_checked() {
        let mk = |name: &str| {
            let mut o = Object::new("App", "web");
            o.spec = serde_json::json!({
                "image": "web:1",
                "volumes": [ { "name": "settings", "source": { "config": { "name": name } } } ]
            });
            validate_spec("App", &o, false)
        };
        assert!(mk("../../etc/shadow").is_err());
        assert!(mk("a/b").is_err());
        assert!(mk("web-settings").is_ok());
    }

    /// Unlike hostPath, a Config projection is namespace-local by construction, so a
    /// tenant may use one — that is the whole point of having Configs.
    #[test]
    fn config_volume_is_allowed_for_a_tenant() {
        let mut o = Object::new("App", "web");
        o.spec = serde_json::json!({
            "image": "web:1",
            "volumes": [ { "name": "settings", "source": { "config": { "name": "c" } } } ]
        });
        assert!(
            validate_spec("App", &o, true).is_ok(),
            "tenants may project Configs"
        );
        // ... while a hostPath from a tenant stays refused.
        let mut hp = Object::new("App", "web");
        hp.spec = serde_json::json!({
            "image": "web:1",
            "volumes": [ { "name": "s", "source": { "hostPath": { "path": "/private/var/run" } } } ]
        });
        assert!(validate_spec("App", &hp, true).is_err());
    }

    /// Paging arithmetic, away from HTTP. The invariants are: a page never exceeds the
    /// limit, a token means "resume strictly after this", and the last page carries none.
    mod paging {
        use super::*;

        fn objs(names: &[&str]) -> Vec<Object> {
            names.iter().map(|n| Object::new("App", n)).collect()
        }

        fn names(items: &[Object]) -> Vec<&str> {
            items.iter().map(|o| o.metadata.name.as_str()).collect()
        }

        #[test]
        fn no_limit_returns_everything_and_no_token() {
            let (items, next) = paginate(objs(&["a", "b", "c"]), None, None);
            assert_eq!(names(&items), ["a", "b", "c"]);
            assert_eq!(next, None);
        }

        /// A limit at or above what's left is the LAST page. Emitting a token there
        /// would cost every client loop an extra round trip returning nothing.
        #[test]
        fn a_limit_at_or_above_the_remainder_is_the_last_page() {
            for limit in [3, 4, 100] {
                let (items, next) = paginate(objs(&["a", "b", "c"]), Some(limit), None);
                assert_eq!(items.len(), 3);
                assert_eq!(next, None, "limit {limit} should not ask for another page");
            }
        }

        #[test]
        fn a_page_is_capped_and_names_where_it_stopped() {
            let (items, next) = paginate(objs(&["a", "b", "c"]), Some(2), None);
            assert_eq!(names(&items), ["a", "b"]);
            assert_eq!(next.as_deref(), Some("default/b"));
        }

        /// Strictly after: the object the token names must not be served twice.
        #[test]
        fn resuming_skips_the_object_the_token_names() {
            let (items, next) = paginate(objs(&["a", "b", "c"]), Some(2), Some("default/b"));
            assert_eq!(names(&items), ["c"]);
            assert_eq!(next, None);
        }

        /// A token for an object deleted since the page was taken must resume at the
        /// next one rather than restarting or returning nothing.
        #[test]
        fn a_token_for_a_vanished_object_resumes_after_where_it_was() {
            let (items, _) = paginate(objs(&["a", "c", "d"]), None, Some("default/b"));
            assert_eq!(names(&items), ["c", "d"]);
        }

        /// A token past the end is an empty last page, not a wrap-around.
        #[test]
        fn a_token_past_the_end_yields_nothing() {
            let (items, next) = paginate(objs(&["a", "b"]), Some(10), Some("default/zzz"));
            assert!(items.is_empty());
            assert_eq!(next, None);
        }

        #[test]
        fn empty_input_is_not_a_page_boundary() {
            let (items, next) = paginate(vec![], Some(10), None);
            assert!(items.is_empty());
            assert_eq!(next, None);
        }

        /// Walking with any page size must visit every object exactly once — the
        /// property the whole scheme rests on.
        #[test]
        fn walking_any_page_size_visits_everything_once() {
            let all: Vec<String> = (0..37).map(|i| format!("app-{i:03}")).collect();
            for size in [1, 2, 5, 36, 37, 38] {
                let mut seen: Vec<String> = Vec::new();
                let mut token: Option<String> = None;
                loop {
                    let page: Vec<Object> = all.iter().map(|n| Object::new("App", n)).collect();
                    let (items, next) = paginate(page, Some(size), token.as_deref());
                    assert!(items.len() <= size);
                    seen.extend(items.iter().map(|o| o.metadata.name.clone()));
                    match next {
                        Some(t) => token = Some(t),
                        None => break,
                    }
                }
                assert_eq!(
                    seen, all,
                    "page size {size} must yield every object in order"
                );
            }
        }

        /// The token is the store key, so it orders the same way the store does —
        /// which is what makes "resume after this" well defined.
        #[test]
        fn the_token_is_the_namespaced_key() {
            let mut o = Object::new("App", "web");
            o.metadata.namespace = "team-a".into();
            assert_eq!(page_token(&o), "team-a/web");
        }

        /// Two namespaces can hold the same name; a bare name would collide and make
        /// one of them unreachable.
        #[test]
        fn tokens_distinguish_the_same_name_in_two_namespaces() {
            let mut a = Object::new("App", "web");
            a.metadata.namespace = "team-a".into();
            let mut b = Object::new("App", "web");
            b.metadata.namespace = "team-b".into();
            assert_ne!(page_token(&a), page_token(&b));
        }
    }

    #[test]
    fn open_paths_bypass_auth() {
        for p in [
            "/",
            "/healthz",
            "/metrics",
            "/raft/append",
            "/api/v1/csr",
            "/bootstrap",
            // The dashboard's bundle, and the client-side routes that reload into it.
            // All of these serve the same compiled-in `index.html`, which holds no
            // cluster data — see `is_guarded_path`.
            "/assets/index-abc123.js",
            "/apps",
            "/apps/default/web",
            "/nodes/node-a",
        ] {
            assert!(is_open_path(p), "{p} should be open");
        }
        // csr does its own auth inline; minting the ticket it consumes stays guarded.
        // Every path that reads or writes cluster state is under /api/, plus /heartbeat.
        for p in [
            "/api/v1/apps",
            "/heartbeat",
            "/api/v1/join-tickets",
            "/api/v1/summary",
            "/api/v1/snapshot",
            "/api/v1/secrets/default/db/deliver",
        ] {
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
    fn a_node_certificate_reads_all_writes_only_what_it_reports_never_deletes() {
        // No node token exists: a node is authenticated purely by its client certificate,
        // whose CN ("alpha") is both the credential and the node it may write.
        let cfg = AuthConfig::new(["admin-tok".to_string()], []);
        let n: Option<&str> = None;
        let d = |path: &str, m: &str| cfg.decide_as(path, m, None, n, Some("alpha"));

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
            .with_ns_token("team-a", "a-tok");
        let n: Option<&str> = None;
        let exec = "/api/v1/apps/default/web/exec";
        // A node (authenticated by its certificate) may NOT write Apps at all: a full-object
        // PUT carries a spec, and letting a node overwrite an App's image/command would turn
        // one compromised node into fleet-wide code execution. Readiness flows via the
        // heartbeat, not an App PUT.
        assert_eq!(
            cfg.decide_as("/api/v1/apps/default/web", "PUT", None, n, Some("node-a")),
            AuthOutcome::Forbidden,
            "a node must not write Apps (spec-overwrite escalation)"
        );
        assert_eq!(
            cfg.decide_as(exec, "POST", None, n, Some("node-a")),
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
        let cfg = AuthConfig::new(["admin-tok".to_string()], []);
        let n: Option<&str> = None;
        let as_bravo = |path: &str, m: &str| cfg.decide_as(path, m, None, n, Some("bravo.local"));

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

    /// There is no shared node token: a node authenticates only by its certificate. A
    /// caller with no certificate (and no other credential) is nobody, even on a
    /// node-writable path — the pre-certificate token fallback is gone, not bypassed.
    #[test]
    fn without_a_certificate_a_caller_is_not_a_node() {
        let cfg = AuthConfig::new(["admin".to_string()], []);
        let n: Option<&str> = None;
        // No certificate, no matching token: unauthorized.
        assert_eq!(
            cfg.decide_as("/api/v1/nodes/default/charlie", "PUT", None, n, None),
            AuthOutcome::Unauthorized
        );
        // An unknown bearer token with no certificate is equally nobody.
        assert_eq!(
            cfg.decide_as(
                "/api/v1/nodes/default/charlie",
                "PUT",
                Some("flt_node_x"),
                n,
                None
            ),
            AuthOutcome::Unauthorized,
            "a bare token proves nothing now that node identity is the certificate"
        );
    }

    /// The control plane presents its own client certificate (`CP_CLIENT_CN`). That CN is
    /// reserved out of the node name space (`valid_node_name`), so it must never be mistaken
    /// for a node — otherwise the CP's client identity would silently gain `Role::Node`.
    #[test]
    fn the_control_plane_client_identity_is_not_a_node() {
        let cfg = AuthConfig::new(["admin-tok".to_string()], []);
        let n: Option<&str> = None;
        assert_eq!(
            cfg.decide_as(
                "/api/v1/nodes/default/x",
                "PUT",
                None,
                n,
                Some(crate::tls::CP_CLIENT_CN)
            ),
            AuthOutcome::Unauthorized,
            "the CP client CN is reserved and is not a node credential"
        );
        // And an invalid CN (empty, path-like, `..`) is nobody either.
        for bad in ["", "../evil", "a/b", "a..b"] {
            assert_eq!(
                cfg.decide_as("/api/v1/nodes/default/x", "PUT", None, n, Some(bad)),
                AuthOutcome::Unauthorized,
                "an invalid CN {bad:?} must not authenticate as a node"
            );
        }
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

    /// The RBAC layer authorizes a bare collection POST against the `?namespace=` query, so
    /// the object must be STORED in that namespace — not in whatever `metadata.namespace` the
    /// body carries. Otherwise a tenant authorized for its own namespace writes into another's
    /// with a mismatched body. Runs through the real auth middleware + handler.
    #[tokio::test]
    async fn a_tenant_cannot_write_across_namespaces_via_a_mismatched_body() {
        use tower::ServiceExt;
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let cfg = AuthConfig::new(["admin".to_string()], []).with_ns_token("team-a", "a-tok");
        let make_app = || {
            router_with(store.clone(), liveness::Liveness::default()).layer(
                axum::middleware::from_fn_with_state(std::sync::Arc::new(cfg.clone()), auth),
            )
        };
        let post = |uri: &str, tok: &str, body: serde_json::Value| {
            let app = make_app();
            let uri = uri.to_string();
            let tok = tok.to_string();
            async move {
                let req = Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("authorization", format!("Bearer {tok}"))
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap();
                app.oneshot(req).await.unwrap().status()
            }
        };

        // Authorized for team-a (via query), body claims team-b: must NOT land in team-b.
        let body = serde_json::json!({
            "metadata": {"namespace": "team-b", "name": "pwned"},
            "spec": {"data": {"k": "v"}}
        });
        let _ = post("/api/v1/configs?namespace=team-a", "a-tok", body).await;
        assert!(
            store.get("Config", "team-b", "pwned").await.is_err(),
            "a team-a tenant wrote a Config into team-b"
        );
        // It lands in the authorized namespace instead — the write still succeeds, just where
        // the token is allowed.
        assert!(
            store.get("Config", "team-a", "pwned").await.is_ok(),
            "the write should be stored in the authorized namespace"
        );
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
    /// The full ghost-node chain, cut at the point where a fake node becomes a secret
    /// recipient.
    ///
    /// A node token may write Node objects, and a collection `POST /api/v1/nodes` carries
    /// the name in the BODY — so the RBAC layer's per-node scoping cannot bind it even under
    /// mTLS. The attacker therefore invents a node and publishes a key it holds; the holder
    /// controller then re-wraps every Secret in the cluster for it. The key must be refused
    /// unless a certificate proves the caller is that node.
    #[test]
    fn a_secrets_key_is_only_accepted_from_the_node_it_belongs_to() {
        let node_with_key = |name: &str| {
            let mut o = Object::new("Node", name);
            o.status = serde_json::json!({ "ready": true, "secrets_key": "QUJD" });
            o
        };
        let key_of = |o: &Object| {
            o.status
                .get("secrets_key")
                .and_then(|v| v.as_str())
                .map(String::from)
        };

        // The legitimate case: alpha's own certificate, alpha's own key.
        let mut mine = node_with_key("alpha");
        guard_secrets_key(&mut mine, Some("alpha"));
        assert_eq!(key_of(&mine).as_deref(), Some("QUJD"));

        // The attack: a valid node credential publishing a key under a name it invented.
        let mut ghost = node_with_key("ghost");
        guard_secrets_key(&mut ghost, Some("alpha"));
        assert!(
            key_of(&ghost).is_none(),
            "a node must not publish a secrets key under another node's name"
        );

        // Token-only cluster: nothing proves which node this is, so no key is accepted.
        // Costs nothing real — secret DELIVERY already requires a client certificate.
        let mut anon = node_with_key("alpha");
        guard_secrets_key(&mut anon, None);
        assert!(key_of(&anon).is_none());

        // A node that publishes no key is untouched, and non-Nodes are never inspected.
        let mut plain = Object::new("Node", "alpha");
        plain.status = serde_json::json!({ "ready": true });
        guard_secrets_key(&mut plain, None);
        assert_eq!(
            plain.status.get("ready").and_then(|v| v.as_bool()),
            Some(true)
        );

        // An explicit null is what the agent sends for a node with no key — not a claim, so
        // it passes through rather than being treated as an attempt.
        let mut none = Object::new("Node", "alpha");
        none.status = serde_json::json!({ "secrets_key": serde_json::Value::Null });
        guard_secrets_key(&mut none, None);
        assert!(none.status.get("secrets_key").is_some_and(|v| v.is_null()));

        // A key of the wrong TYPE is still a claim. Consumers happen to read this with
        // `as_str()` and would ignore a number — but the guard must not lean on that, or it
        // holds only for as long as every reader keeps rejecting the same shapes.
        for odd in [
            serde_json::json!(42),
            serde_json::json!({ "k": "v" }),
            serde_json::json!(["QUJD"]),
            serde_json::json!(""),
        ] {
            let mut o = Object::new("Node", "ghost");
            o.status = serde_json::json!({ "secrets_key": odd });
            guard_secrets_key(&mut o, Some("alpha"));
            assert!(
                o.status.get("secrets_key").is_none(),
                "a non-string secrets_key must not slip past the identity check"
            );
        }
    }

    /// A heartbeat is what makes a node *live*, and the holder controller re-wraps every
    /// Secret for any live node that publishes a `secrets_key`. So "which node is this?"
    /// must come from the certificate, not the body — otherwise one node's credential can
    /// animate any name, including a Node object it wrote itself.
    #[tokio::test]
    async fn a_heartbeat_cannot_claim_another_nodes_name() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let live = liveness::Liveness::default();
        let router = router_with(Arc::new(MemoryStore::new()), live.clone());
        let beat = |as_node: &str, claim: &str| {
            let mut req = Request::builder()
                .method("POST")
                .uri("/heartbeat")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "node": claim, "sandbox_count": 0 }).to_string(),
                ))
                .unwrap();
            req.extensions_mut()
                .insert(crate::peercert::PeerIdentity(as_node.to_string()));
            router.clone().oneshot(req)
        };

        // alpha beating as itself is fine...
        assert_eq!(
            beat("alpha", "alpha").await.unwrap().status(),
            StatusCode::OK
        );
        assert!(live.fresh("alpha", 15));

        // ...but alpha may not animate "ghost", which is the primitive that would hand it
        // every Secret in the cluster once the holder controller sees a live node.
        assert_eq!(
            beat("alpha", "ghost").await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        assert!(
            !live.fresh("ghost", 15),
            "a refused heartbeat must not have recorded liveness"
        );
    }

    /// A Node's status is carried verbatim by `fleet restore`, so a snapshot can assert
    /// anything it likes about liveness. The read overlay must therefore be authoritative in
    /// BOTH directions: it sets the age from the live feed, and strips a stored one when
    /// there is no feed to set it from.
    ///
    /// Without the strip, a crafted snapshot ships a node that does not exist carrying
    /// `heartbeat_age_secs: 0`, nothing overwrites it, and every client reading the API sees
    /// a live node. `fleet trustee reseed` chooses its re-wrap targets by exactly this
    /// field — so it would wrap every Secret in the cluster for whatever key that fake node
    /// published.
    #[tokio::test]
    async fn a_forged_heartbeat_age_cannot_survive_a_read() {
        let live = liveness::Liveness::default();
        let mut node = Object::new("Node", "ghost");
        node.status = serde_json::json!({
            "ready": true,
            "heartbeat_age_secs": 0,
            "secrets_key": "an-attacker-supplied-key",
        });

        let read = with_liveness(node.clone(), &live.read());
        assert!(
            read.status.get("heartbeat_age_secs").is_none(),
            "a stored heartbeat age must be stripped for a node with no live beat, or it \
             is a forgeable liveness claim"
        );

        // The same object once it genuinely beats: the age is real and derived.
        live.record("ghost", 0, Default::default(), Default::default());
        let beating = with_liveness(node, &live.read());
        assert!(
            beating
                .status
                .get("heartbeat_age_secs")
                .and_then(|v| v.as_u64())
                .is_some_and(|age| age < 5),
            "a node that just beat must report a fresh, derived age"
        );
    }

    #[tokio::test]
    async fn node_reads_carry_the_live_heartbeat_not_the_registration_time() {
        let live = liveness::Liveness::default();
        let mut node = Object::new("Node", "alpha");
        // Registered long ago; that must NOT be mistaken for the heartbeat.
        node.status = serde_json::json!({ "ready": true, "heartbeat": 1_000_000_u64 });

        // Never seen: no live age at all (rather than a wrong one).
        let bare = with_liveness(node.clone(), &live.read());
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
            with_liveness(node.clone(), &live.read())
                .status
                .get("sandbox_count")
                .and_then(|v| v.as_u64()),
            Some(0),
            "no heartbeat yet: the registration count stands"
        );

        // Once it beats, the age is fresh — despite the ancient registration time — and the
        // live sandbox count is overlaid over the stale registration 0.
        live.record("alpha", 3, Default::default(), Default::default());
        let fresh = with_liveness(node.clone(), &live.read());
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
        assert!(with_liveness(app, &live.read())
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
