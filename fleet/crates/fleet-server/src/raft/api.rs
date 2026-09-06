// SPDX-License-Identifier: MIT

//! Receive side of the Raft transport: the `/raft/*` HTTP endpoints each node
//! serves. `append-entries`/`vote`/`install-snapshot` feed openraft's own protocol;
//! `write` lets a follower forward a client command to the leader; `join` admits a
//! new node. Merged into the apiserver router when `fleet server --raft` runs.
//!
//! These endpoints are served **open** by the generic apiserver auth middleware (they are
//! in [`crate::is_open_path`]) because a Raft peer's credential isn't a bearer token. Their
//! real gate is [`require_cp_identity`]: `/raft/write` applies arbitrary state-machine
//! commands and `/raft/join` admits a voter, so leaving them reachable by anyone who can
//! open a socket would hand an unauthenticated caller full control of cluster state. When
//! the cluster runs mTLS, every control-plane peer presents the fixed control-plane client
//! identity ([`crate::tls::CP_CLIENT_CN`] — see `tls.rs`/`proxy.rs`: it is minted once and
//! shared across control-plane servers, not per-server), so we require exactly that here.
//!
//! Enforcement is gated on mTLS being configured: without a client CA there is no verified
//! identity to check (plain-HTTP dev / trusted-network mode), so the router is built without
//! the layer and behaves as before.

use super::store::RaftStore;
use super::{Command, CommandResponse, NodeId, TypeConfig};
use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use openraft::error::{InstallSnapshotError, RaftError};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use serde::Deserialize;
use std::sync::Arc;

/// Build the `/raft/*` router. When `enforce_cp_identity` is set (the cluster runs with a
/// client CA, i.e. mTLS), every route requires the caller's verified client-certificate
/// identity to be exactly [`crate::tls::CP_CLIENT_CN`]. When unset (no mTLS), the routes are
/// unauthenticated — the caller has opted into a trusted network by not configuring mTLS.
pub fn router(store: Arc<RaftStore>, enforce_cp_identity: bool) -> Router {
    let mut r = Router::new()
        .route("/raft/append-entries", post(append))
        .route("/raft/vote", post(vote))
        .route("/raft/install-snapshot", post(snapshot))
        .route("/raft/write", post(write))
        .route("/raft/join", post(join))
        .route("/raft/leave", post(leave))
        .route("/raft/status", get(status))
        .with_state(store);
    if enforce_cp_identity {
        r = r.layer(axum::middleware::from_fn(require_cp_identity));
    }
    r
}

/// Require the connection's verified client-certificate identity to be exactly the control
/// plane's own ([`crate::tls::CP_CLIENT_CN`]). rustls has already validated any presented
/// certificate against the cluster CA during the handshake, so a matching `PeerIdentity`
/// here is proof the caller holds the control-plane client key — not merely *some* node
/// cert (every node's cert is CA-signed too, which is why "signed by our CA" is not enough).
/// A missing or non-matching identity is refused, never unwrapped.
async fn require_cp_identity(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    match req.extensions().get::<crate::peercert::PeerIdentity>() {
        Some(crate::peercert::PeerIdentity(cn)) if cn == crate::tls::CP_CLIENT_CN => {
            next.run(req).await
        }
        _ => (
            axum::http::StatusCode::UNAUTHORIZED,
            "raft endpoints require the control-plane client certificate",
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct IdReq {
    id: NodeId,
}

async fn leave(
    State(s): State<Arc<RaftStore>>,
    Json(req): Json<IdReq>,
) -> Json<Result<(), String>> {
    Json(s.leave(req.id).await.map_err(|e| e.to_string()))
}

/// Cluster status: this node's role, term, leader, and voter set.
async fn status(State(s): State<Arc<RaftStore>>) -> Json<serde_json::Value> {
    let m = s.raft.metrics().borrow().clone();
    let members: Vec<NodeId> = m.membership_config.membership().voter_ids().collect();
    Json(serde_json::json!({
        "id": m.id,
        "state": format!("{:?}", m.state),
        "term": m.current_term,
        "leader": m.current_leader,
        "lastLog": m.last_log_index,
        "members": members,
    }))
}

type Infallible = openraft::error::Infallible;

async fn append(
    State(s): State<Arc<RaftStore>>,
    Json(req): Json<AppendEntriesRequest<TypeConfig>>,
) -> Json<Result<AppendEntriesResponse<NodeId>, RaftError<NodeId, Infallible>>> {
    Json(s.raft.append_entries(req).await)
}

async fn vote(
    State(s): State<Arc<RaftStore>>,
    Json(req): Json<VoteRequest<NodeId>>,
) -> Json<Result<VoteResponse<NodeId>, RaftError<NodeId, Infallible>>> {
    Json(s.raft.vote(req).await)
}

async fn snapshot(
    State(s): State<Arc<RaftStore>>,
    Json(req): Json<InstallSnapshotRequest<TypeConfig>>,
) -> Json<Result<InstallSnapshotResponse<NodeId>, RaftError<NodeId, InstallSnapshotError>>> {
    Json(s.raft.install_snapshot(req).await)
}

/// Leader-only: apply a forwarded client command through consensus.
async fn write(
    State(s): State<Arc<RaftStore>>,
    Json(cmd): Json<Command>,
) -> Json<Result<CommandResponse, String>> {
    Json(
        s.raft
            .client_write(cmd)
            .await
            .map(|r| r.data)
            .map_err(|e| e.to_string()),
    )
}

#[derive(Deserialize)]
struct JoinReq {
    id: NodeId,
    addr: String,
    /// Promote into the voter set (write quorum). Default true; false = read-only
    /// learner replica.
    #[serde(default = "yes")]
    voter: bool,
}

fn yes() -> bool {
    true
}

async fn join(
    State(s): State<Arc<RaftStore>>,
    Json(req): Json<JoinReq>,
) -> Json<Result<(), String>> {
    Json(
        s.join(req.id, req.addr, req.voter)
            .await
            .map_err(|e| e.to_string()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peercert::PeerIdentity;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use tower::ServiceExt;

    /// A minimal router carrying just the guard, over a dummy route — exercises exactly the
    /// authorization decision without standing up a real Raft store.
    fn guarded() -> Router {
        Router::new()
            .route("/raft/write", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn(require_cp_identity))
    }

    async fn status_of(req: Request<Body>) -> StatusCode {
        guarded().oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn cp_identity_is_accepted() {
        let mut req = Request::builder()
            .uri("/raft/write")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(PeerIdentity(crate::tls::CP_CLIENT_CN.to_string()));
        assert_eq!(status_of(req).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_node_cert_is_refused() {
        // A plain node's CA-signed cert (CN = its own name) must NOT reach /raft/*: every
        // node cert chains to the CA, so "signed by us" is not the bar — the fixed
        // control-plane identity is.
        let mut req = Request::builder()
            .uri("/raft/write")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(PeerIdentity("bravo.local".to_string()));
        assert_eq!(status_of(req).await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn no_identity_is_refused() {
        // The unauthenticated attacker case: a connection with no client certificate.
        let req = Request::builder()
            .uri("/raft/write")
            .body(Body::empty())
            .unwrap();
        assert_eq!(status_of(req).await, StatusCode::UNAUTHORIZED);
    }
}
