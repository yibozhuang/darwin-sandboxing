// SPDX-License-Identifier: MIT

//! The Raft state machine: the entire cluster state (every resource) plus the watch
//! bus. `apply` runs committed [`Command`]s deterministically — the same create/
//! update/delete semantics as `MemoryStore` — and emits a `WatchEvent` per change.
//! Snapshots serialize the whole map so a lagging/new node can catch up.

use super::{CmdError, Command, CommandResponse, NodeId, TypeConfig};
use fleet_api::resource::{Key, Object, WatchEvent};
use openraft::storage::{RaftStateMachine, Snapshot};
use openraft::{
    EntryPayload, LogId, RaftSnapshotBuilder, SnapshotMeta, StorageError, StorageIOError,
    StoredMembership,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

/// The applied cluster state. Mirrors `MemoryStore`'s data model. `data` is
/// (de)serialized as a flat `Vec<Object>` — JSON can't key a map on a struct, and
/// each Object already carries its own kind/namespace/name.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct StateMachineData {
    pub last_applied: Option<LogId<NodeId>>,
    pub last_membership: StoredMembership<NodeId, openraft::BasicNode>,
    #[serde(serialize_with = "ser_data", deserialize_with = "de_data")]
    pub data: BTreeMap<Key, Object>,
    pub rev: u64,
}

fn ser_data<S: serde::Serializer>(m: &BTreeMap<Key, Object>, s: S) -> Result<S::Ok, S::Error> {
    m.values().cloned().collect::<Vec<Object>>().serialize(s)
}
fn de_data<'de, D: serde::Deserializer<'de>>(d: D) -> Result<BTreeMap<Key, Object>, D::Error> {
    let v = Vec::<Object>::deserialize(d)?;
    Ok(v.into_iter().map(|o| (o.key(), o)).collect())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSnapshot {
    pub meta: SnapshotMeta<NodeId, openraft::BasicNode>,
    pub data: Vec<u8>,
}

/// On-disk form of the state machine: applied state + latest snapshot.
#[derive(Default, Serialize, Deserialize)]
struct Persisted {
    state: StateMachineData,
    snapshot: Option<StoredSnapshot>,
}

#[derive(Clone)]
pub struct StateMachineStore {
    pub state: Arc<Mutex<StateMachineData>>,
    /// Live watch feed (mirrors MemoryStore's broadcast bus).
    pub bus: broadcast::Sender<WatchEvent>,
    snapshot_idx: Arc<Mutex<u64>>,
    current_snapshot: Arc<Mutex<Option<StoredSnapshot>>>,
    persist: Option<std::path::PathBuf>,
    /// Last time we wrote the full state to disk — the per-apply checkpoint is debounced
    /// off this (serializing the whole state on every write is O(n) per write, i.e.
    /// O(n²) over a ramp). The raft log covers writes between checkpoints; snapshots
    /// force a checkpoint so disk is never behind the log's purge point.
    last_save: Arc<Mutex<std::time::Instant>>,
}

impl Default for StateMachineStore {
    fn default() -> Self {
        let (bus, _) = broadcast::channel(1024);
        StateMachineStore {
            state: Arc::new(Mutex::new(StateMachineData::default())),
            bus,
            snapshot_idx: Arc::new(Mutex::new(0)),
            current_snapshot: Arc::new(Mutex::new(None)),
            persist: None,
            last_save: Arc::new(Mutex::new(
                std::time::Instant::now() - std::time::Duration::from_secs(3600),
            )),
        }
    }
}

impl StateMachineStore {
    /// Open a durable state machine at `path`, loading any applied state + snapshot.
    pub fn open(path: std::path::PathBuf) -> Self {
        let mut sm = Self::default();
        if let Some(p) = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Persisted>(&b).ok())
        {
            *sm.state.lock().unwrap() = p.state;
            *sm.current_snapshot.lock().unwrap() = p.snapshot;
        }
        sm.persist = Some(path);
        sm
    }

    /// Atomically persist applied state + latest snapshot (best-effort). Per-apply
    /// checkpoints (`force == false`) are debounced so a burst of writes doesn't
    /// serialize the whole state every time; the raft log recovers writes since the
    /// last checkpoint. Snapshot builds pass `force == true` so disk is current at the
    /// point openraft may purge the log to.
    fn save(&self, force: bool) {
        let Some(path) = &self.persist else { return };
        {
            let mut last = self.last_save.lock().unwrap();
            if !force && last.elapsed() < std::time::Duration::from_millis(500) {
                return;
            }
            *last = std::time::Instant::now();
        }
        let p = Persisted {
            state: self.state.lock().unwrap().clone(),
            snapshot: self.current_snapshot.lock().unwrap().clone(),
        };
        if let Ok(bytes) = serde_json::to_vec(&p) {
            let tmp = path.with_extension("smtmp");
            if std::fs::write(&tmp, &bytes).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }
}

fn now() -> String {
    format!(
        "{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    )
}

impl StateMachineData {
    /// Apply one command, returning the response and (optionally) a watch event to
    /// broadcast. Deterministic: same log -> same state + response on every node.
    fn apply_command(&mut self, cmd: Command) -> (CommandResponse, Option<WatchEvent>) {
        match cmd {
            Command::Create(mut obj) => {
                let key = obj.key();
                if self.data.contains_key(&key) {
                    return (
                        err(CmdError::AlreadyExists {
                            kind: key.kind,
                            namespace: key.namespace,
                            name: key.name,
                        }),
                        None,
                    );
                }
                self.rev += 1;
                obj.metadata.uid = Some(uuid::Uuid::new_v4().to_string());
                obj.metadata.resource_version = self.rev;
                obj.metadata.creation_timestamp = Some(now());
                self.data.insert(key, obj.clone());
                (ok(obj.clone()), Some(WatchEvent::Added(obj)))
            }
            Command::Update(mut obj) => {
                let key = obj.key();
                let Some(existing) = self.data.get(&key) else {
                    return (
                        err(CmdError::NotFound {
                            kind: key.kind,
                            namespace: key.namespace,
                            name: key.name,
                        }),
                        None,
                    );
                };
                if obj.metadata.resource_version != 0
                    && obj.metadata.resource_version != existing.metadata.resource_version
                {
                    return (
                        err(CmdError::Conflict(format!(
                            "{}/{}",
                            key.namespace, key.name
                        ))),
                        None,
                    );
                }
                obj.metadata.uid = existing.metadata.uid.clone();
                obj.metadata.creation_timestamp = existing.metadata.creation_timestamp.clone();
                self.rev += 1;
                obj.metadata.resource_version = self.rev;
                self.data.insert(key, obj.clone());
                (ok(obj.clone()), Some(WatchEvent::Modified(obj)))
            }
            Command::Delete {
                kind,
                namespace,
                name,
            } => {
                let key = Key {
                    kind: kind.clone(),
                    namespace: namespace.clone(),
                    name: name.clone(),
                };
                match self.data.remove(&key) {
                    Some(removed) => (ok(removed.clone()), Some(WatchEvent::Deleted(removed))),
                    None => (
                        err(CmdError::NotFound {
                            kind,
                            namespace,
                            name,
                        }),
                        None,
                    ),
                }
            }
        }
    }
}

fn ok(object: Object) -> CommandResponse {
    CommandResponse {
        object: Some(object),
        error: None,
    }
}
fn err(e: CmdError) -> CommandResponse {
    CommandResponse {
        object: None,
        error: Some(e),
    }
}

impl RaftSnapshotBuilder<TypeConfig> for StateMachineStore {
    async fn build_snapshot(&mut self) -> Result<Snapshot<TypeConfig>, StorageError<NodeId>> {
        let (data_bytes, last_applied, last_membership) = {
            let state = self.state.lock().unwrap();
            (
                serde_json::to_vec(&*state)
                    .map_err(|e| StorageIOError::write_snapshot(None, &e))?,
                state.last_applied,
                state.last_membership.clone(),
            )
        };
        let idx = {
            let mut i = self.snapshot_idx.lock().unwrap();
            *i += 1;
            *i
        };
        let snapshot_id = format!(
            "{}-{}",
            last_applied.map(|l| l.index).unwrap_or_default(),
            idx
        );
        let meta = SnapshotMeta {
            last_log_id: last_applied,
            last_membership,
            snapshot_id,
        };
        *self.current_snapshot.lock().unwrap() = Some(StoredSnapshot {
            meta: meta.clone(),
            data: data_bytes.clone(),
        });
        self.save(true);
        Ok(Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(data_bytes)),
        })
    }
}

impl RaftStateMachine<TypeConfig> for StateMachineStore {
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<
        (
            Option<LogId<NodeId>>,
            StoredMembership<NodeId, openraft::BasicNode>,
        ),
        StorageError<NodeId>,
    > {
        let state = self.state.lock().unwrap();
        Ok((state.last_applied, state.last_membership.clone()))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<CommandResponse>, StorageError<NodeId>>
    where
        I: IntoIterator<Item = openraft::Entry<TypeConfig>> + openraft::OptionalSend,
    {
        let mut responses = Vec::new();
        let mut events = Vec::new();
        {
            let mut state = self.state.lock().unwrap();
            for entry in entries {
                state.last_applied = Some(entry.log_id);
                let resp = match entry.payload {
                    EntryPayload::Blank => CommandResponse::default(),
                    EntryPayload::Normal(cmd) => {
                        let (r, ev) = state.apply_command(cmd);
                        if let Some(ev) = ev {
                            events.push(ev);
                        }
                        r
                    }
                    EntryPayload::Membership(mem) => {
                        state.last_membership = StoredMembership::new(Some(entry.log_id), mem);
                        CommandResponse::default()
                    }
                };
                responses.push(resp);
            }
        }
        self.save(false);
        for ev in events {
            let _ = self.bus.send(ev);
        }
        Ok(responses)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<Cursor<Vec<u8>>>, StorageError<NodeId>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<NodeId, openraft::BasicNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), StorageError<NodeId>> {
        let bytes = snapshot.into_inner();
        let restored: StateMachineData = serde_json::from_slice(&bytes)
            .map_err(|e| StorageIOError::read_snapshot(Some(meta.signature()), &e))?;
        *self.state.lock().unwrap() = restored;
        *self.current_snapshot.lock().unwrap() = Some(StoredSnapshot {
            meta: meta.clone(),
            data: bytes,
        });
        self.save(true); // just installed a full snapshot — persist it now
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<TypeConfig>>, StorageError<NodeId>> {
        Ok(self
            .current_snapshot
            .lock()
            .unwrap()
            .clone()
            .map(|s| Snapshot {
                meta: s.meta,
                snapshot: Box::new(Cursor::new(s.data)),
            }))
    }
}
