// SPDX-License-Identifier: MIT

//! `POST /api/v1/csr` — the control plane signing a node's certificate request.
//!
//! This is how a node gets an identity of its own instead of sharing one cluster-wide
//! bearer token with every other node. The shape matters:
//!
//! * **The node generates its own keypair and sends only a CSR.** The private key never
//!   travels, so "this connection is bravo" is something only bravo can assert.
//! * **The control plane assigns the Common Name** — it never honours the one in the CSR.
//!   A CSR is attacker-controlled input; trusting its CN would let any holder of a join
//!   ticket mint `CN=charlie` and impersonate it, defeating the entire feature.
//! * **Certificates are short-lived** ([`crate::tls::NODE_CERT_DAYS`]) and agents renew at
//!   half-life. A credential that never expires is a bearer token with extra steps.
//!
//! This endpoint is served **open** (see [`crate::is_open_path`]) — it does its own
//! authorization inline rather than through the generic bearer-token RBAC, because the two
//! callers it actually has don't fit that shape:
//!
//! * **Renewing** (the caller already holds a certificate): authenticated by the mTLS
//!   handshake itself — `peer` is `Some`, and it may only renew *itself*.
//! * **First join** (no certificate yet): authenticated by a [`crate::jointicket`] naming
//!   this exact node, single-use. There is no fallback to the cluster-wide node token —
//!   that token cannot tell nodes apart, so accepting it here would let any holder mint a
//!   certificate for any name, which is exactly what a join ticket exists to prevent.

use axum::extract::State;
use axum::http::StatusCode;
use axum::{Json, Router};
use fleet_api::Store;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;

/// What a node asks for.
#[derive(Deserialize, Serialize)]
pub struct SignRequest {
    /// The node's name. Becomes the certificate's Common Name — see the module docs for
    /// why this is only as trustworthy as whatever authenticated the caller.
    pub node: String,
    /// PEM-encoded certificate signing request. Only its public key is used.
    pub csr_pem: String,
    /// This node's one-time join ticket (see [`crate::jointicket`]). Required at first
    /// join (no certificate yet); ignored when renewing, where the mTLS certificate
    /// already presented is the proof.
    #[serde(default)]
    pub ticket: Option<String>,
}

/// What it gets back.
#[derive(Serialize, Deserialize, Debug)]
pub struct SignResponse {
    /// The signed certificate (PEM).
    pub cert_pem: String,
    /// The cluster CA, so a node can verify the control plane without a second fetch.
    pub ca_pem: String,
    /// Days until this certificate expires — the agent renews at half-life.
    pub valid_days: i64,
}

/// The CA material the signer needs, plus the store to redeem join tickets against. Held
/// only by the control plane.
#[derive(Clone)]
pub struct SignerState {
    pub ca_pem: PathBuf,
    pub ca_key_pem: PathBuf,
    pub store: Arc<dyn Store>,
}

/// Routes for certificate issuance, to merge into the apiserver. Served open (see the
/// module docs) — authorization happens inside the handler, not the generic middleware.
pub fn router(state: SignerState) -> Router {
    Router::new()
        .route("/api/v1/csr", axum::routing::post(sign))
        .with_state(Arc::new(state))
}

/// A node name must be a plausible hostname before it becomes a certificate identity:
/// it ends up in a Common Name and in authorization comparisons, so anything exotic
/// (path separators, wildcards, empty) is refused rather than normalised. Also used by
/// `jointicket` — a ticket names a node the same way a certificate does.
pub(crate) fn valid_node_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 253
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        && !n.starts_with('.')
        && !n.starts_with('-')
        && !n.contains("..")
        // A node named exactly the control plane's own client identity would be issued a
        // certificate whose CN equals [`crate::tls::CP_CLIENT_CN`] — and a node's endpoint
        // authorizes the control plane by that CN (see `fleet-agent`'s `require_cp_identity`).
        // Such a node could then reach *every other* node's `/exec` as if it were the CP.
        // The name space for nodes and the CP's fixed identity must not overlap.
        && n != crate::tls::CP_CLIENT_CN
}

async fn sign(
    State(st): State<Arc<SignerState>>,
    peer: Option<axum::extract::Extension<crate::peercert::PeerIdentity>>,
    Json(req): Json<SignRequest>,
) -> Result<Json<SignResponse>, (StatusCode, String)> {
    if !valid_node_name(&req.node) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("invalid node name {:?}", req.node),
        ));
    }
    match &peer {
        // A caller that already has an identity is renewing, and may only renew *itself*.
        // Without this, a node holding a valid certificate could ask for a certificate
        // naming another node and escalate into impersonating it — turning the feature
        // against itself.
        Some(axum::extract::Extension(crate::peercert::PeerIdentity(me))) => {
            if me != &req.node {
                tracing::warn!(
                    identity = %me, requested = %req.node,
                    "refused a certificate request for another node's identity"
                );
                return Err((
                    StatusCode::FORBIDDEN,
                    format!("{me} may not request a certificate for {}", req.node),
                ));
            }
        }
        // First-time joiner: no certificate to prove identity, so a join ticket naming
        // this exact node is the only way in — see the module docs for why the old
        // cluster-wide-token fallback is gone, not merely bypassed for this case.
        None => {
            let ticket = req.ticket.as_deref().ok_or_else(|| {
                (
                    StatusCode::FORBIDDEN,
                    "a join ticket is required to obtain a certificate".to_string(),
                )
            })?;
            crate::jointicket::verify_and_consume(&st.store, &req.node, ticket)
                .await
                .map_err(|e| {
                    tracing::warn!(node = %req.node, reason = e, "refused a first-join certificate request");
                    (StatusCode::FORBIDDEN, e.to_string())
                })?;
        }
    }
    let ca_pem = std::fs::read_to_string(&st.ca_pem).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("reading CA: {e}"),
        )
    })?;
    let ca_key_pem = std::fs::read_to_string(&st.ca_key_pem).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("reading CA key: {e}"),
        )
    })?;
    let cert_pem = crate::tls::sign_node_csr(&ca_pem, &ca_key_pem, &req.csr_pem, &req.node)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("signing CSR: {e:#}")))?;
    tracing::info!(node = %req.node, days = crate::tls::NODE_CERT_DAYS, "issued node certificate");
    Ok(Json(SignResponse {
        cert_pem,
        ca_pem,
        valid_days: crate::tls::NODE_CERT_DAYS,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_names_that_could_confuse_an_identity_are_refused() {
        for ok in ["alpha.local", "charlie", "node-01.example.com"] {
            assert!(valid_node_name(ok), "{ok} should be accepted");
        }
        // These end up in a Common Name and in "is this node allowed to write node X?"
        // comparisons — normalising them would be a way to smuggle an identity.
        for bad in [
            "",
            "*",             // wildcard
            "../etc/passwd", // traversal
            "a/b",           // path separator
            "node name",     // space
            ".leading-dot",
            "-leading-dash",
            "a..b",           // empty label
            "alpha\ncharlie", // injection
        ] {
            assert!(!valid_node_name(bad), "{bad:?} must be refused");
        }
        // A node must never be able to take the control plane's own client identity: a
        // cert with `CN=CP_CLIENT_CN` would pass a node's `require_cp_identity` gate and
        // reach every other node's `/exec`.
        assert!(
            !valid_node_name(crate::tls::CP_CLIENT_CN),
            "a node named after the control plane's identity must be refused"
        );
    }

    /// Mint a join ticket the way `jointicket::mint` does, for use directly in a
    /// `SignRequest` — this module's tests care about `sign`'s own logic, not the mint
    /// HTTP handler (that's `jointicket`'s own test module).
    async fn ticket_for(store: &Arc<dyn fleet_api::Store>, node: &str) -> String {
        crate::jointicket::mint(
            State(store.clone()),
            Json(crate::jointicket::MintRequest {
                node: node.to_string(),
                ttl_secs: None,
            }),
        )
        .await
        .unwrap()
        .0
        .ticket
    }

    /// End-to-end through the handler: a node asking to be someone else gets its own
    /// identity. This is the same property `tls::sign_node_csr` guarantees, asserted at
    /// the API boundary so a future refactor of the handler can't quietly lose it.
    #[tokio::test]
    async fn the_handler_signs_the_authenticated_name_not_the_requested_one() {
        let dir = std::env::temp_dir().join(format!("fleet-csr-{}", uuid::Uuid::new_v4()));
        crate::tls::gen_certs(&dir, &[]).unwrap();
        let store: Arc<dyn fleet_api::Store> = Arc::new(fleet_api::MemoryStore::new());
        let st = Arc::new(SignerState {
            ca_pem: dir.join("ca.pem"),
            ca_key_pem: dir.join("ca-key.pem"),
            store: store.clone(),
        });

        // A CSR that claims to be charlie...
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name
            .push(rcgen::DnType::CommonName, "charlie.local");
        let csr_pem = p.serialize_request(&key).unwrap().pem().unwrap();

        // ...submitted for bravo, with a join ticket minted for bravo.
        // No client certificate yet: this is a first join.
        let ticket = ticket_for(&store, "bravo.local").await;
        let out = sign(
            State(st.clone()),
            None,
            Json(SignRequest {
                node: "bravo.local".into(),
                csr_pem,
                ticket: Some(ticket),
            }),
        )
        .await
        .expect("should sign");
        let parsed = rcgen::CertificateParams::from_ca_cert_pem(&out.cert_pem).unwrap();
        let cn = parsed
            .distinguished_name
            .get(&rcgen::DnType::CommonName)
            .and_then(|v| match v {
                rcgen::DnValue::Utf8String(s) => Some(s.clone()),
                _ => None,
            })
            .unwrap_or_default();
        assert_eq!(cn, "bravo.local", "the CSR's claimed CN must be ignored");
        assert_eq!(out.valid_days, crate::tls::NODE_CERT_DAYS);
        assert!(out.ca_pem.contains("BEGIN CERTIFICATE"));

        // No ticket at all: refused, not merely "unauthenticated" — this is the whole
        // point of the gap this closes.
        let no_ticket = sign(
            State(st.clone()),
            None,
            Json(SignRequest {
                node: "charlie.local".into(),
                csr_pem: "irrelevant".into(),
                ticket: None,
            }),
        )
        .await;
        assert_eq!(
            no_ticket.unwrap_err().0,
            StatusCode::FORBIDDEN,
            "a first join with no ticket at all must be refused"
        );

        // Garbage in the CSR is a client error, not a 500 — checked after a valid ticket
        // so this exercises the CSR-parsing failure specifically, not the ticket check.
        let bad_ticket = ticket_for(&store, "bravo").await;
        let bad = sign(
            State(st.clone()),
            None,
            Json(SignRequest {
                node: "bravo".into(),
                csr_pem: "not a csr".into(),
                ticket: Some(bad_ticket),
            }),
        )
        .await;
        assert_eq!(bad.unwrap_err().0, StatusCode::BAD_REQUEST);

        // An *identified* caller renewing may only name itself, and needs no ticket at
        // all. Without the self-only check, holding a valid certificate would be a route
        // to obtaining someone else's.
        let key2 = rcgen::KeyPair::generate().unwrap();
        let csr2 = rcgen::CertificateParams::new(vec![])
            .unwrap()
            .serialize_request(&key2)
            .unwrap()
            .pem()
            .unwrap();
        let escalate = sign(
            State(st),
            Some(axum::extract::Extension(crate::peercert::PeerIdentity(
                "bravo.local".into(),
            ))),
            Json(SignRequest {
                node: "charlie.local".into(),
                csr_pem: csr2,
                ticket: None,
            }),
        )
        .await;
        assert_eq!(
            escalate.unwrap_err().0,
            StatusCode::FORBIDDEN,
            "an identified node must not request another node's certificate"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
