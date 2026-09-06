// SPDX-License-Identifier: MIT

//! Raft-replicated control-plane store (P2b). The whole cluster state (every
//! resource) is a Raft state machine; mutations are proposed to the leader, and
//! once committed they apply on every node. This lives entirely behind the
//! [`fleet_api::Store`] seam, so the scheduler/apiserver are unchanged — a
//! `RaftStore` is swapped in for `MemoryStore`. Single-node first (proves the
//! consensus path end-to-end), then multi-node membership + leader forwarding.

use fleet_api::Object;
use serde::{Deserialize, Serialize};
use std::io::Cursor;

pub mod api;
pub mod log;
pub mod network;
pub mod sm;
pub mod store;

pub use store::RaftStore;

/// A proposed mutation to the cluster state. This is the Raft log entry payload;
/// applying it deterministically produces the same state on every node.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Command {
    Create(Object),
    Update(Object),
    Delete {
        kind: String,
        namespace: String,
        name: String,
    },
}

/// A store error that survived being applied through the log. Deterministic given
/// the log, so it travels as data in the [`CommandResponse`] rather than as a Raft
/// error — and maps straight back to `StoreError` (preserving 404/409 semantics).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum CmdError {
    AlreadyExists {
        kind: String,
        namespace: String,
        name: String,
    },
    NotFound {
        kind: String,
        namespace: String,
        name: String,
    },
    Conflict(String),
    Invalid(String),
}

/// The result of applying a [`Command`], returned to the proposing client.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CommandResponse {
    pub object: Option<Object>,
    pub error: Option<CmdError>,
}

pub type NodeId = u64;

openraft::declare_raft_types!(
    pub TypeConfig:
        D = Command,
        R = CommandResponse,
        NodeId = NodeId,
        Node = openraft::BasicNode,
);

pub type Raft = openraft::Raft<TypeConfig>;

/// URL scheme for inter-node calls: HTTPS when the cluster is running TLS (a CA is
/// configured), else HTTP.
pub(crate) fn scheme() -> &'static str {
    if std::env::var("FLEET_CA").is_ok() {
        "https"
    } else {
        "http"
    }
}
