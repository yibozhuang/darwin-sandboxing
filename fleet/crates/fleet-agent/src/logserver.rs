// SPDX-License-Identifier: MIT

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
//!
//! **"Loopback" bounds who can reach this from another machine, not who can reach it from
//! this one.** A sandbox runs on the node, so it reaches loopback like any other local
//! process — measured, and not restricted by anything else in the stack: `NetworkPolicy` is
//! scoped to the overlay range, so a loopback destination falls outside it entirely. On a
//! real node that costs nothing, because [`require_cp_identity`] refuses a caller without
//! the control plane's certificate and a sandbox has none (pinned by
//! `requires_the_control_planes_identity_over_mtls_for_logs_and_exec`). In the `tls: None`
//! dev agent there is no such gate, so any workload it runs can call `/exec/:name` on any
//! sandbox on the box. That is a reason to keep the dev agent for development, not a
//! property of it worth relying on.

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
    /// This node's secrets key, for `/rewrap`. `None` on a node without one (no Secure
    /// Enclave, or the helper missing) — such a node simply cannot act as a holder.
    secrets_key: Option<Arc<dyn crate::sekey::SecretsKey>>,
    /// The cluster store, used to check that a `/rewrap` target is a PUBLISHED recipient.
    /// `None` means the node cannot check, and therefore refuses to re-wrap at all.
    store: Option<Arc<dyn fleet_api::Store>>,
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

/// Ask this node to re-wrap a data key it already holds, for another recipient.
#[derive(serde::Deserialize)]
struct RewrapRequest {
    /// THIS node's existing wrap of the data key.
    mine: fleet_api::envelope::Recipient,
    /// Who the new wrap is for (`node:<name>` / `trustee:<name>`).
    target_id: String,
    /// The target's public key, X9.63 uncompressed, base64.
    target_pub: String,
}

/// The reply carries **only** the new recipient entry.
///
/// It must never include the ciphertext, and there is nothing here to make that a
/// judgement call: this type has one field. A holder that is not also a reader can
/// therefore re-wrap without ever being handed the content — the separation the whole
/// holder/reader distinction depends on (docs/secrets.md).
#[derive(serde::Serialize)]
struct RewrapReply {
    recipient: fleet_api::envelope::Recipient,
}

/// Whether `target_pub` is a key that `target_id` actually published.
///
/// Both halves matter: the key must appear in the cluster AND under the id being claimed,
/// so an attacker cannot present a legitimate node's *name* with a key of its own.
async fn target_is_published(
    store: &dyn fleet_api::Store,
    target_id: &str,
    target_pub: &[u8],
) -> bool {
    let matches = |published: Option<&str>| {
        published
            .and_then(fleet_api::envelope::unb64_raw)
            .is_some_and(|k| k == target_pub)
    };
    if let Some(node) = target_id.strip_prefix("node:") {
        return match store.get("Node", "default", node).await {
            Ok(o) => matches(o.status.get("secrets_key").and_then(|v| v.as_str())),
            Err(_) => false,
        };
    }
    if let Some(name) = target_id.strip_prefix("trustee:") {
        return match store.get("Trustee", "", name).await {
            Ok(o) => serde_json::from_value::<fleet_api::kinds::TrusteeSpec>(o.spec)
                .ok()
                .is_some_and(|s| matches(Some(&s.public_key))),
            Err(_) => false,
        };
    }
    false
}

async fn rewrap(
    State(st): State<LogState>,
    Json(req): Json<RewrapRequest>,
) -> axum::response::Response {
    let Some(key) = st.secrets_key.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "this node has no secrets key, so it cannot re-wrap",
        )
            .into_response();
    };
    let target_pub = match fleet_api::envelope::unb64_raw(&req.target_pub) {
        Some(p) => p,
        None => return (StatusCode::BAD_REQUEST, "target_pub is not base64").into_response(),
    };
    let eph_pub = match fleet_api::envelope::unb64_raw(&req.mine.eph_pub) {
        Some(p) => p,
        None => return (StatusCode::BAD_REQUEST, "mine.eph_pub is not base64").into_response(),
    };
    // THE key check. Without it this endpoint is a decryption oracle: whoever can call it
    // supplies any public key, gets the data key wrapped to it, and — since the control
    // plane also stores the ciphertext — reads the secret outright. No workload scheduled,
    // no object written, nothing to notice.
    //
    // So only re-wrap for a key some recipient actually PUBLISHED: a Node's
    // `status.secrets_key` or a Trustee's `spec.public_key`.
    //
    // BE PRECISE ABOUT WHAT THIS BUYS. The lookup goes through this agent's store, which is
    // the control plane — so a COMPROMISED control plane is not held by it at all: it can
    // answer this one query with a Node it never wrote, collect the re-wrap, and leave no
    // object behind. It can also tell exactly which query to lie to, since the agent's
    // verification GET follows the CP's own /rewrap call. A node has no view of cluster
    // state independent of the control plane, so nothing checkable here can fix that; it
    // would take signed objects or a quorum read the node could verify itself.
    //
    // What the check does stop is the oracle for anyone who is NOT the control plane but
    // can reach this endpoint, and control-plane BUGS that would otherwise hand out a wrap
    // for an arbitrary key. Both are worth stopping. See fleet/docs/secrets.md.
    match &st.store {
        Some(store) => {
            if !target_is_published(store.as_ref(), &req.target_id, &target_pub).await {
                tracing::warn!(target = %req.target_id,
                    "refusing to re-wrap for a key no Node or Trustee has published");
                return (
                    StatusCode::FORBIDDEN,
                    "target is not a published Node or Trustee key",
                )
                    .into_response();
            }
        }
        None => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "cannot verify the re-wrap target without cluster state",
            )
                .into_response()
        }
    }
    // Unwrap in the Enclave, then immediately re-wrap. The data key exists only inside
    // this function; it is never written, logged, or returned.
    let shared = match key.ecdh(&eph_pub) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "rewrap: ECDH failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "ecdh failed").into_response();
        }
    };
    let dek = match fleet_api::envelope::unwrap_dek(&req.mine, &shared) {
        Ok(d) => d,
        // Do not distinguish "not my wrap" from "malformed": both mean this node cannot
        // serve the request, and saying which would confirm what it does hold.
        Err(_) => return (StatusCode::FORBIDDEN, "cannot unwrap that key").into_response(),
    };
    match fleet_api::envelope::wrap_dek(&req.target_id, &target_pub, &dek) {
        Ok(recipient) => Json(RewrapReply { recipient }).into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "rewrap: wrapping for the target failed");
            (StatusCode::BAD_REQUEST, "cannot wrap for that target").into_response()
        }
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
    secrets_key: Option<Arc<dyn crate::sekey::SecretsKey>>,
    store: Option<Arc<dyn fleet_api::Store>>,
) -> std::io::Result<u16> {
    let mut app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/metrics", get(metrics))
        .route("/logs/:name", get(read_log))
        .route("/exec/:name", post(exec))
        // Re-wrap a data key for another recipient. This is how a new node (or a new
        // trustee) obtains a secret without anything in the control plane ever being able
        // to read it: a current holder unwraps in its own Enclave and re-wraps for the
        // target, and the control plane only relays opaque blobs.
        .route("/rewrap", post(rewrap))
        .with_state(LogState {
            dsbx_root,
            node,
            sandbox_count,
            secrets_key,
            store,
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

    /// `/rewrap` must not be a decryption oracle.
    ///
    /// Without a check on the target, whoever can call this endpoint supplies any public
    /// key, receives the data key wrapped to it, and — since the control plane also stores
    /// the ciphertext — reads the secret outright. No workload scheduled, no object
    /// written, nothing to notice. That would make "the control plane cannot read a
    /// Secret" false, so the refusal is the property, not the convenience.
    #[tokio::test]
    async fn rewrap_refuses_a_key_nobody_published() {
        use crate::sekey::SecretsKey;
        use fleet_api::envelope;
        let Some(_) = crate::sekey::tests_helper_present() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("fleet-oracle-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let holder = crate::sekey::EnclaveKey::load_or_create(&dir.join("h.key")).unwrap();

        let (mut sealed, dek) = envelope::seal(b"the-content").unwrap();
        sealed.put_recipient(
            envelope::wrap_dek("node:holder", &holder.public_key().unwrap(), &dek).unwrap(),
        );
        let mine = sealed.recipient("node:holder").unwrap().clone();

        // A key the attacker generated. Nothing in the cluster has published it.
        let attacker = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
        let attacker_pub = attacker.public_key().to_sec1_bytes().to_vec();

        let store: Arc<dyn fleet_api::Store> = Arc::new(fleet_api::MemoryStore::new());
        let st = LogState {
            dsbx_root: dir.clone(),
            node: "holder".into(),
            sandbox_count: Arc::new(AtomicU64::new(0)),
            secrets_key: Some(Arc::new(holder)),
            store: Some(store.clone()),
        };
        let ask = |id: &str, pk: &[u8]| {
            let st = st.clone();
            let (id, pk, mine) = (id.to_string(), pk.to_vec(), mine.clone());
            async move {
                rewrap(
                    axum::extract::State(st),
                    axum::Json(RewrapRequest {
                        mine,
                        target_id: id,
                        target_pub: envelope::b64(&pk),
                    }),
                )
                .await
                .status()
            }
        };

        assert_eq!(
            ask("node:evil", &attacker_pub).await,
            StatusCode::FORBIDDEN,
            "an unpublished key must be refused"
        );
        // ... and claiming a REAL node's name with the attacker's key must fail too.
        let mut real = fleet_api::Object::new("Node", "real");
        let realkey = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng)
            .public_key()
            .to_sec1_bytes()
            .to_vec();
        real.status = serde_json::json!({ "secrets_key": envelope::b64(&realkey) });
        store.create(real).await.unwrap();
        assert_eq!(
            ask("node:real", &attacker_pub).await,
            StatusCode::FORBIDDEN,
            "a real node's NAME with someone else's key must be refused"
        );
        // The genuine pairing is accepted.
        assert_eq!(ask("node:real", &realkey).await, StatusCode::OK);

        // A node with no way to check cluster state refuses rather than guessing.
        let blind = LogState { store: None, ..st };
        assert_eq!(
            rewrap(
                axum::extract::State(blind),
                axum::Json(RewrapRequest {
                    mine,
                    target_id: "node:real".into(),
                    target_pub: envelope::b64(&realkey),
                }),
            )
            .await
            .status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "unable to verify must mean refuse, not allow"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The end-to-end holder handoff, and the property that makes a holder safe: it
    /// re-wraps a data key for a new recipient **without ever being given the ciphertext**.
    /// The reply type has exactly one field for that reason.
    #[tokio::test]
    async fn a_holder_rewraps_for_a_new_recipient_without_seeing_the_content() {
        use crate::sekey::SecretsKey;
        use fleet_api::envelope;
        let Some(_) = crate::sekey::tests_helper_present() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("fleet-rewrap-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let holder = crate::sekey::EnclaveKey::load_or_create(&dir.join("holder.key")).unwrap();
        let newcomer = crate::sekey::EnclaveKey::load_or_create(&dir.join("new.key")).unwrap();

        // A secret sealed and wrapped for the holder only.
        let (mut sealed, dek) = envelope::seal(b"the-content").unwrap();
        sealed.put_recipient(
            envelope::wrap_dek("node:holder", &holder.public_key().unwrap(), &dek).unwrap(),
        );
        let mine = sealed.recipient("node:holder").unwrap().clone();

        // The newcomer has PUBLISHED its key as a Node — without that, re-wrapping for it
        // is refused (see `target_is_published`).
        let store: Arc<dyn fleet_api::Store> = Arc::new(fleet_api::MemoryStore::new());
        let mut n = fleet_api::Object::new("Node", "new");
        n.status = serde_json::json!({
            "secrets_key": envelope::b64(&newcomer.public_key().unwrap()),
        });
        store.create(n).await.unwrap();

        let st = LogState {
            dsbx_root: dir.clone(),
            node: "holder".into(),
            sandbox_count: Arc::new(AtomicU64::new(0)),
            secrets_key: Some(Arc::new(holder)),
            store: Some(store.clone()),
        };
        let res = rewrap(
            axum::extract::State(st.clone()),
            axum::Json(RewrapRequest {
                mine: mine.clone(),
                target_id: "node:new".into(),
                target_pub: envelope::b64(&newcomer.public_key().unwrap()),
            }),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        let body_s = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            !body_s.contains(&sealed.ciphertext),
            "a rewrap reply must never carry the ciphertext: {body_s}"
        );
        let reply: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let new_entry: envelope::Recipient =
            serde_json::from_value(reply["recipient"].clone()).unwrap();

        // The newcomer can now open the secret with its own key.
        let eph = envelope::unb64_raw(&new_entry.eph_pub).unwrap();
        let got = envelope::unwrap_dek(&new_entry, &newcomer.ecdh(&eph).unwrap()).unwrap();
        assert_eq!(got, dek, "the re-wrapped key must open the same secret");
        assert_eq!(envelope::open(&sealed, &got).unwrap(), b"the-content");

        // A node that is NOT a holder cannot re-wrap: its Enclave derives a different
        // shared secret, so the unwrap fails and the request is refused.
        let outsider = crate::sekey::EnclaveKey::load_or_create(&dir.join("out.key")).unwrap();
        let st2 = LogState {
            secrets_key: Some(Arc::new(outsider)),
            ..st
        };
        let res = rewrap(
            axum::extract::State(st2),
            axum::Json(RewrapRequest {
                mine,
                target_id: "node:new".into(),
                target_pub: envelope::b64(&newcomer.public_key().unwrap()),
            }),
        )
        .await;
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "a non-holder must not be able to re-wrap"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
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
