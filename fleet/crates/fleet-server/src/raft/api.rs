//! Receive side of the Raft transport: the `/raft/*` HTTP endpoints each node
//! serves. `append-entries`/`vote`/`install-snapshot` feed openraft's own protocol;
//! `write` lets a follower forward a client command to the leader; `join` admits a
//! new node. Merged into the apiserver router when `fleet server --raft` runs.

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

pub fn router(store: Arc<RaftStore>) -> Router {
    Router::new()
        .route("/raft/append-entries", post(append))
        .route("/raft/vote", post(vote))
        .route("/raft/install-snapshot", post(snapshot))
        .route("/raft/write", post(write))
        .route("/raft/join", post(join))
        .route("/raft/leave", post(leave))
        .route("/raft/status", get(status))
        .with_state(store)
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
