// SPDX-License-Identifier: MIT

//! Per-node, single-use join tickets — what proves a first-time joiner should be issued
//! *this specific node's* identity, not just any name it asks for.
//!
//! Before this, `POST /api/v1/csr` at first join was authenticated by the cluster-wide
//! node token: whoever held it could request a certificate for any node name (see
//! `csr.rs`'s module docs — that was the honest limit this module closes). A join ticket
//! is minted for one node name, expires, and is destroyed the instant it's redeemed —
//! `verify_and_consume`'s `delete` *is* the redemption, so two concurrent requests racing
//! the same ticket can't both win.
//!
//! Minting (`POST /api/v1/join-tickets`) is behind the normal admin-only RBAC gate — an
//! operator runs it once per node, right before joining that node, and hands the returned
//! ticket to `fleet bootstrap agent --join-ticket`. There is no fallback: a node with no
//! valid ticket for its name gets no certificate, and (per fleet-agent's logserver docs) a
//! node with no certificate can't serve its own endpoint at all.

use axum::extract::State;
use axum::http::StatusCode;
use axum::{Json, Router};
use fleet_api::{Object, Store, DEFAULT_NAMESPACE};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// A ticket's `spec`. Only the secret's hash is stored — the plaintext exists nowhere but
/// the mint response, exactly once.
#[derive(Serialize, Deserialize, Debug, Clone)]
struct TicketSpec {
    secret_hash: String,
    expires_at: u64,
}

#[derive(Deserialize)]
pub struct MintRequest {
    pub node: String,
    /// Seconds until the ticket expires unused. Defaults to `DEFAULT_TTL_SECS` — a ticket
    /// is meant to be redeemed within minutes of minting, not stockpiled.
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct MintResponse {
    /// The ticket, shown exactly once — the control plane keeps only its hash.
    pub ticket: String,
    pub node: String,
    pub expires_at: u64,
}

const DEFAULT_TTL_SECS: u64 = 3600;

fn hash(secret: &str) -> String {
    let mut h = Sha256::new();
    h.update(secret.as_bytes());
    h.finalize().iter().fold(String::new(), |mut s, b| {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Compare two hashes without leaking which byte first differed through timing.
fn secret_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `POST /api/v1/join-tickets`, to merge into the apiserver. Guarded by the normal
/// `/api/v1` auth middleware — "join-tickets" isn't in `NODE_WRITABLE`, so only a
/// cluster-admin token reaches this (a node token, even a valid one, is refused).
///
/// Deliberately a *different* literal path from the registered kind's plural
/// (`/api/v1/jointickets`, no hyphen — `fleet get jointickets` / delete a stale one via
/// the generic per-kind routes). Minting needs bespoke handling (the server generates the
/// secret; a client-supplied `secret_hash` would let anyone mint their own "valid" ticket),
/// so it isn't the generic `POST /api/v1/:plural` — using a distinct path sidesteps any
/// question of which handler a shared literal-vs-wildcard route would resolve to.
pub fn router(store: Arc<dyn Store>) -> Router {
    Router::new()
        .route("/api/v1/join-tickets", axum::routing::post(mint))
        .with_state(store)
}

// pub(crate): csr.rs's own tests mint tickets directly to set up first-join scenarios,
// without going through this module's HTTP layer.
pub(crate) async fn mint(
    State(store): State<Arc<dyn Store>>,
    Json(req): Json<MintRequest>,
) -> Result<Json<MintResponse>, (StatusCode, String)> {
    if !crate::csr::valid_node_name(&req.node) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("invalid node name {:?}", req.node),
        ));
    }
    let ttl = req.ttl_secs.unwrap_or(DEFAULT_TTL_SECS);
    let secret = format!("fjt_{}", uuid::Uuid::new_v4().simple());
    let expires_at = now() + ttl;
    let obj = Object::new("JoinTicket", &req.node).with_spec(&TicketSpec {
        secret_hash: hash(&secret),
        expires_at,
    });

    // Reissuing replaces any ticket already outstanding for this node: an operator who
    // lost the first one, or let it expire, shouldn't have to clean up manually first.
    let _ = store
        .delete("JoinTicket", DEFAULT_NAMESPACE, &req.node)
        .await;
    store
        .create(obj)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    tracing::info!(node = %req.node, ttl_secs = ttl, "minted a join ticket");
    Ok(Json(MintResponse {
        ticket: secret,
        node: req.node,
        expires_at,
    }))
}

/// Verify `presented` is a live, unused, unexpired ticket for `node`, and consume it.
///
/// The `delete` at the end *is* the redemption, not a cleanup step after one: the store's
/// `delete` succeeds for exactly one caller even if two requests race the same ticket, so
/// there's no window where both could be told "valid" and proceed to sign.
pub async fn verify_and_consume(
    store: &Arc<dyn Store>,
    node: &str,
    presented: &str,
) -> Result<(), &'static str> {
    let obj = store
        .get("JoinTicket", DEFAULT_NAMESPACE, node)
        .await
        .map_err(|_| "no join ticket for this node")?;
    let spec: TicketSpec = serde_json::from_value(obj.spec).map_err(|_| "corrupt join ticket")?;
    if now() > spec.expires_at {
        // Expired tickets are inert regardless, but clearing it here means a *new* mint
        // for this node doesn't need to race the old one's delete-then-create in `mint`.
        let _ = store.delete("JoinTicket", DEFAULT_NAMESPACE, node).await;
        return Err("join ticket expired");
    }
    if !secret_eq(&hash(presented), &spec.secret_hash) {
        return Err("invalid join ticket");
    }
    store
        .delete("JoinTicket", DEFAULT_NAMESPACE, node)
        .await
        .map_err(|_| "join ticket already used")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_api::MemoryStore;

    fn store() -> Arc<dyn Store> {
        Arc::new(MemoryStore::new())
    }

    #[tokio::test]
    async fn a_fresh_ticket_verifies_exactly_once() {
        let s = store();
        let resp = mint(
            State(s.clone()),
            Json(MintRequest {
                node: "bravo.local".into(),
                ttl_secs: None,
            }),
        )
        .await
        .unwrap()
        .0;
        assert!(resp.ticket.starts_with("fjt_"));

        verify_and_consume(&s, "bravo.local", &resp.ticket)
            .await
            .expect("a fresh ticket for the right node must verify");

        // Single-use: the same ticket again is refused.
        let again = verify_and_consume(&s, "bravo.local", &resp.ticket).await;
        assert_eq!(again, Err("no join ticket for this node"));
    }

    #[tokio::test]
    async fn a_ticket_only_verifies_for_its_own_node() {
        let s = store();
        let resp = mint(
            State(s.clone()),
            Json(MintRequest {
                node: "bravo.local".into(),
                ttl_secs: None,
            }),
        )
        .await
        .unwrap()
        .0;

        let wrong_node = verify_and_consume(&s, "charlie.local", &resp.ticket).await;
        assert_eq!(wrong_node, Err("no join ticket for this node"));

        // The ticket for its real node must still be untouched (the failed attempt above
        // must not have consumed it).
        verify_and_consume(&s, "bravo.local", &resp.ticket)
            .await
            .expect("the real node's ticket must still be live");
    }

    #[tokio::test]
    async fn a_wrong_secret_is_refused_and_does_not_consume_the_real_ticket() {
        let s = store();
        let resp = mint(
            State(s.clone()),
            Json(MintRequest {
                node: "bravo.local".into(),
                ttl_secs: None,
            }),
        )
        .await
        .unwrap()
        .0;

        let wrong = verify_and_consume(&s, "bravo.local", "fjt_not-the-secret").await;
        assert_eq!(wrong, Err("invalid join ticket"));

        // A guess must not burn the real ticket — the legitimate node still gets to join.
        verify_and_consume(&s, "bravo.local", &resp.ticket)
            .await
            .expect("a wrong guess must not consume the real ticket");
    }

    #[tokio::test]
    async fn an_expired_ticket_is_refused() {
        let s = store();
        let expired = Object::new("JoinTicket", "bravo.local").with_spec(&TicketSpec {
            secret_hash: hash("fjt_whatever"),
            expires_at: now().saturating_sub(1),
        });
        s.create(expired).await.unwrap();

        let out = verify_and_consume(&s, "bravo.local", "fjt_whatever").await;
        assert_eq!(out, Err("join ticket expired"));
    }

    #[tokio::test]
    async fn reissuing_replaces_a_ticket_the_operator_never_used() {
        let s = store();
        let first = mint(
            State(s.clone()),
            Json(MintRequest {
                node: "bravo.local".into(),
                ttl_secs: None,
            }),
        )
        .await
        .unwrap()
        .0;
        let second = mint(
            State(s.clone()),
            Json(MintRequest {
                node: "bravo.local".into(),
                ttl_secs: None,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_ne!(first.ticket, second.ticket, "each mint is a fresh secret");

        // The old ticket no longer works...
        let old = verify_and_consume(&s, "bravo.local", &first.ticket).await;
        assert_eq!(old, Err("invalid join ticket"));
        // ...but the new one does.
        verify_and_consume(&s, "bravo.local", &second.ticket)
            .await
            .expect("the reissued ticket must work");
    }

    #[tokio::test]
    async fn mint_rejects_an_implausible_node_name() {
        // Reuses csr::valid_node_name — asserted end-to-end via the handler here so a
        // future refactor of either side can't quietly let one drift from the other.
        let bad = mint(
            State(store()),
            Json(MintRequest {
                node: "../etc/passwd".into(),
                ttl_secs: None,
            }),
        )
        .await;
        assert_eq!(bad.unwrap_err().0, StatusCode::BAD_REQUEST);
    }
}
