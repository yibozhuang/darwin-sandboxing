// SPDX-License-Identifier: MIT

//! `RaftStore` — the [`fleet_api::Store`] implemented over a Raft consensus group.
//! Mutations become log entries proposed to the leader (`client_write`); once
//! committed they apply on every node. Reads are served locally from the applied
//! state machine; watches tail the state machine's broadcast bus. Behind the Store
//! seam, so the apiserver/scheduler are identical to the `MemoryStore` build.

use super::log::LogStore;
use super::network::NetworkFactory;
use super::sm::{StateMachineData, StateMachineStore};
use super::{CmdError, Command, CommandResponse, NodeId, Raft};
use async_trait::async_trait;
use fleet_api::store::{Result as StoreResult, WatchStream};
use fleet_api::{List, Object, Store, StoreError};
use openraft::{BasicNode, Config};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

pub struct RaftStore {
    pub id: NodeId,
    pub raft: Raft,
    sm: StateMachineStore,
}

fn store_err(e: CmdError) -> StoreError {
    match e {
        CmdError::AlreadyExists {
            kind,
            namespace,
            name,
        } => StoreError::AlreadyExists {
            kind,
            namespace,
            name,
        },
        CmdError::NotFound {
            kind,
            namespace,
            name,
        } => StoreError::NotFound {
            kind,
            namespace,
            name,
        },
        CmdError::Conflict(s) => StoreError::Conflict(s),
        CmdError::Invalid(s) => StoreError::Invalid(s),
    }
}

impl RaftStore {
    /// Build the Raft node. With `data_dir`, the log + state machine persist to disk
    /// (durable across a cold start); without it, both are in-memory (a restarted
    /// node re-syncs from a live quorum).
    pub async fn new(
        id: NodeId,
        data_dir: Option<std::path::PathBuf>,
    ) -> anyhow::Result<Arc<Self>> {
        let config = Arc::new(
            Config {
                cluster_name: "fleet".into(),
                // Generous election timeouts: under heavy load a busy leader may be slow
                // to send Raft heartbeats, and tight timeouts (100/300ms) would depose it
                // constantly — every election has a no-leader window where writes fail.
                // Wider timeouts trade slightly slower failover for stability at scale.
                election_timeout_min: 1500,
                election_timeout_max: 3000,
                heartbeat_interval: 500,
                // Snapshot + purge often so the on-disk log stays small. The log store
                // rewrites its file per append, so an unbounded log makes a write burst
                // (e.g. thousands of nodes registering) O(n²); keeping the log short
                // bounds that. Laggards that fall behind the purge point catch up via a
                // snapshot install.
                snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(1000),
                max_in_snapshot_log_to_keep: 200,
                ..Default::default()
            }
            .validate()?,
        );
        let (log, sm) = match &data_dir {
            Some(dir) => {
                std::fs::create_dir_all(dir)?;
                (
                    LogStore::open(dir.join("raft-log.json")),
                    StateMachineStore::open(dir.join("raft-sm.json")),
                )
            }
            None => (LogStore::default(), StateMachineStore::default()),
        };
        let raft = Raft::new(id, config, NetworkFactory, log, sm.clone()).await?;
        Ok(Arc::new(RaftStore { id, raft, sm }))
    }

    /// Form a single-node cluster (self as the only voter) if not yet initialized.
    /// Idempotent: an already-initialized cluster returns an error we ignore.
    pub async fn init_single(&self, addr: String) -> anyhow::Result<()> {
        let mut members = BTreeMap::new();
        members.insert(self.id, BasicNode::new(addr));
        match self.raft.initialize(members).await {
            Ok(_) => tracing::info!(id = self.id, "initialized single-node raft cluster"),
            Err(e) => tracing::debug!("raft already initialized: {e}"),
        }
        Ok(())
    }

    /// Is this node the current Raft leader? Controllers run only on the leader, so at
    /// scale we don't pay N× the scheduler/controller cost (and followers don't churn
    /// on writes that would just be forwarded/rejected).
    pub fn is_leader(&self) -> bool {
        self.raft.metrics().borrow().current_leader == Some(self.id)
    }

    /// Admit a new node. It's always added as a learner (receives replication + can
    /// serve reads); if `voter` it's then promoted into the voter set (participates in
    /// the write quorum). Learners scale reads without slowing writes; voters give
    /// fault tolerance but enlarge the quorum (keep the voter count small: 3 or 5).
    /// Runs on the leader (openraft forwards these membership writes if called on a
    /// follower).
    pub async fn join(&self, id: NodeId, addr: String, voter: bool) -> anyhow::Result<()> {
        self.raft
            .add_learner(id, BasicNode::new(addr), true)
            .await?;
        if voter {
            let mut voters: BTreeSet<NodeId> = self
                .raft
                .metrics()
                .borrow()
                .membership_config
                .voter_ids()
                .collect();
            voters.insert(id);
            self.raft.change_membership(voters, false).await?;
        }
        tracing::info!(id, voter, "node joined raft cluster");
        Ok(())
    }

    /// Remove a node from the voter set (graceful membership shrink). Runs on the
    /// leader; openraft forwards if called on a follower.
    pub async fn leave(&self, id: NodeId) -> anyhow::Result<()> {
        let mut voters: BTreeSet<NodeId> = self
            .raft
            .metrics()
            .borrow()
            .membership_config
            .voter_ids()
            .collect();
        voters.remove(&id);
        self.raft.change_membership(voters, false).await?;
        tracing::info!(id, "node removed from raft cluster");
        Ok(())
    }

    fn with_state<T>(&self, f: impl FnOnce(&StateMachineData) -> T) -> T {
        f(&self.sm.state.lock().unwrap())
    }

    /// Propose a mutation through Raft. On a follower, `client_write` returns
    /// ForwardToLeader; we then re-issue the command to the leader's `/raft/write`.
    async fn propose(&self, cmd: Command) -> StoreResult<Object> {
        match self.raft.client_write(cmd.clone()).await {
            Ok(resp) => finish(resp.data),
            Err(e) => {
                if let Some(f) = e.forward_to_leader::<BasicNode>() {
                    if let Some(node) = &f.leader_node {
                        return self.forward(cmd, node.addr.clone()).await;
                    }
                }
                Err(StoreError::Invalid(format!("raft write: {e}")))
            }
        }
    }

    /// Re-issue a command to the leader's `/raft/write` endpoint (blocking ureq).
    async fn forward(&self, cmd: Command, addr: String) -> StoreResult<Object> {
        let url = format!("{}://{addr}/raft/write", super::scheme());
        let joined = tokio::task::spawn_blocking(
            move || -> Result<Result<CommandResponse, String>, String> {
                fleet_api::client::build_agent()
                    .post(&url)
                    .send_json(&cmd)
                    .map_err(|e| e.to_string())?
                    .into_json()
                    .map_err(|e| e.to_string())
            },
        )
        .await;
        match joined {
            Ok(Ok(Ok(resp))) => finish(resp),
            Ok(Ok(Err(msg))) | Ok(Err(msg)) => Err(StoreError::Invalid(format!("forward: {msg}"))),
            Err(e) => Err(StoreError::Invalid(format!("forward: {e}"))),
        }
    }
}

fn finish(r: CommandResponse) -> StoreResult<Object> {
    if let Some(e) = r.error {
        return Err(store_err(e));
    }
    r.object
        .ok_or_else(|| StoreError::Invalid("empty raft response".into()))
}

#[async_trait]
impl Store for RaftStore {
    async fn create(&self, obj: Object) -> StoreResult<Object> {
        self.propose(Command::Create(obj)).await
    }

    async fn get(&self, kind: &str, namespace: &str, name: &str) -> StoreResult<Object> {
        self.with_state(|s| {
            s.data
                .values()
                .find(|o| {
                    o.kind == kind && o.metadata.namespace == namespace && o.metadata.name == name
                })
                .cloned()
                .ok_or_else(|| StoreError::NotFound {
                    kind: kind.into(),
                    namespace: namespace.into(),
                    name: name.into(),
                })
        })
    }

    async fn list(&self, kind: &str, namespace: Option<&str>) -> StoreResult<List> {
        self.with_state(|s| {
            let items: Vec<Object> = s
                .data
                .values()
                .filter(|o| o.kind == kind)
                .filter(|o| namespace.is_none_or(|ns| o.metadata.namespace == ns))
                .cloned()
                .collect();
            Ok(List {
                kind: format!("{kind}List"),
                api_version: "core/v1".into(),
                items,
                resource_version: s.rev,
                continue_token: None,
            })
        })
    }

    async fn update(&self, obj: Object) -> StoreResult<Object> {
        self.propose(Command::Update(obj)).await
    }

    async fn delete(&self, kind: &str, namespace: &str, name: &str) -> StoreResult<Object> {
        self.propose(Command::Delete {
            kind: kind.into(),
            namespace: namespace.into(),
            name: name.into(),
        })
        .await
    }

    fn watch(&self, kind: &str) -> WatchStream {
        let kind = kind.to_string();
        let rx = self.sm.bus.subscribe();
        Box::pin(
            BroadcastStream::new(rx)
                .filter_map(|e| e.ok())
                .filter(move |e| e.object().kind == kind),
        )
    }
}
