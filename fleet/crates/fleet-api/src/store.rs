// SPDX-License-Identifier: MIT

//! The storage abstraction. Everything above it (apiserver, controllers) speaks
//! [`Store`]; the backend can be the in-memory map here (P0) or a Raft-replicated
//! state machine (P2) without any caller change. Keys are `(kind, namespace,
//! name)`; every mutation bumps a global `resource_version` and emits a
//! [`WatchEvent`], which is how watches (and, later, informers) work.

use crate::resource::{Key, List, Object, WatchEvent};
use async_trait::async_trait;
use futures::Stream;
use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("{kind} '{namespace}/{name}' not found")]
    NotFound {
        kind: String,
        namespace: String,
        name: String,
    },
    #[error("{kind} '{namespace}/{name}' already exists")]
    AlreadyExists {
        kind: String,
        namespace: String,
        name: String,
    },
    #[error("conflict: {0} was modified (stale resourceVersion)")]
    Conflict(String),
    #[error("invalid: {0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, StoreError>;
pub type WatchStream = Pin<Box<dyn Stream<Item = WatchEvent> + Send>>;

/// Backend-agnostic cluster store.
#[async_trait]
pub trait Store: Send + Sync + 'static {
    async fn create(&self, obj: Object) -> Result<Object>;
    async fn get(&self, kind: &str, namespace: &str, name: &str) -> Result<Object>;
    /// List a kind, optionally scoped to a namespace (None = all namespaces).
    async fn list(&self, kind: &str, namespace: Option<&str>) -> Result<List>;
    /// Update with optimistic concurrency: the object's `resource_version` must
    /// match the stored one (0 = don't check).
    async fn update(&self, obj: Object) -> Result<Object>;
    async fn delete(&self, kind: &str, namespace: &str, name: &str) -> Result<Object>;
    /// Stream every change to `kind` from now on (live tail).
    fn watch(&self, kind: &str) -> WatchStream;
}

/// In-memory store: a sorted map + a broadcast bus for watches. Optionally durable
/// via a disk snapshot (P2a) — every mutation writes an atomic snapshot, loaded on
/// start, so the control plane survives restarts. Full Raft HA (P2b) reuses this
/// snapshot shape as its state-machine snapshot. Watches tail live changes only;
/// historical replay ("watch since rV") arrives with the Raft change log.
pub struct MemoryStore {
    data: RwLock<BTreeMap<Key, Object>>,
    rev: AtomicU64,
    bus: broadcast::Sender<WatchEvent>,
    /// If set, every mutation snapshots to this file.
    persist: Option<std::path::PathBuf>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Snapshot {
    rev: u64,
    objects: Vec<Object>,
}

impl Default for MemoryStore {
    fn default() -> Self {
        let (bus, _) = broadcast::channel(1024);
        MemoryStore {
            data: RwLock::new(BTreeMap::new()),
            rev: AtomicU64::new(0),
            bus,
            persist: None,
        }
    }
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Open a durable store at `path`, loading any existing snapshot. Every mutation
    /// thereafter is persisted.
    pub fn open(path: std::path::PathBuf) -> Self {
        let mut s = Self::default();
        if let Ok(bytes) = std::fs::read(&path) {
            if let Ok(snap) = serde_json::from_slice::<Snapshot>(&bytes) {
                let mut data = s.data.write().unwrap();
                for o in snap.objects {
                    data.insert(o.key(), o);
                }
                s.rev.store(snap.rev, Ordering::SeqCst);
            }
        }
        s.persist = Some(path);
        s
    }

    /// Atomically snapshot the store to disk (temp file + rename). Best-effort.
    fn snapshot(&self, data: &BTreeMap<Key, Object>) {
        let Some(path) = &self.persist else {
            return;
        };
        let snap = Snapshot {
            rev: self.rev.load(Ordering::SeqCst),
            objects: data.values().cloned().collect(),
        };
        if let Ok(bytes) = serde_json::to_vec(&snap) {
            let tmp = path.with_extension("tmp");
            if std::fs::write(&tmp, &bytes).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }

    fn next_rev(&self) -> u64 {
        self.rev.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn now() -> String {
        // RFC3339-ish; a real clock lib comes later. Seconds since epoch is fine.
        let s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        format!("{s}")
    }
}

#[async_trait]
impl Store for MemoryStore {
    async fn create(&self, mut obj: Object) -> Result<Object> {
        let key = obj.key();
        let mut data = self.data.write().unwrap();
        if data.contains_key(&key) {
            return Err(StoreError::AlreadyExists {
                kind: key.kind,
                namespace: key.namespace,
                name: key.name,
            });
        }
        obj.metadata.uid = Some(uuid::Uuid::new_v4().to_string());
        obj.metadata.resource_version = self.next_rev();
        obj.metadata.creation_timestamp = Some(Self::now());
        data.insert(key, obj.clone());
        self.snapshot(&data);
        let _ = self.bus.send(WatchEvent::Added(obj.clone()));
        Ok(obj)
    }

    async fn get(&self, kind: &str, namespace: &str, name: &str) -> Result<Object> {
        let key = Key {
            kind: kind.into(),
            namespace: namespace.into(),
            name: name.into(),
        };
        self.data
            .read()
            .unwrap()
            .get(&key)
            .cloned()
            .ok_or_else(|| StoreError::NotFound {
                kind: kind.into(),
                namespace: namespace.into(),
                name: name.into(),
            })
    }

    async fn list(&self, kind: &str, namespace: Option<&str>) -> Result<List> {
        let data = self.data.read().unwrap();
        let items: Vec<Object> = data
            .values()
            .filter(|o| o.kind == kind)
            .filter(|o| namespace.is_none_or(|ns| o.metadata.namespace == ns))
            .cloned()
            .collect();
        Ok(List {
            kind: format!("{kind}List"),
            api_version: "core/v1".into(),
            items,
            resource_version: self.rev.load(Ordering::SeqCst),
            // Paging is an apiserver concern, not a store one — a store list is always
            // the whole kind (see `fleet_server::paginate`).
            continue_token: None,
        })
    }

    async fn update(&self, mut obj: Object) -> Result<Object> {
        let key = obj.key();
        let mut data = self.data.write().unwrap();
        let existing = data.get(&key).ok_or_else(|| StoreError::NotFound {
            kind: key.kind.clone(),
            namespace: key.namespace.clone(),
            name: key.name.clone(),
        })?;
        if obj.metadata.resource_version != 0
            && obj.metadata.resource_version != existing.metadata.resource_version
        {
            return Err(StoreError::Conflict(format!(
                "{}/{}",
                key.namespace, key.name
            )));
        }
        // Preserve system-owned metadata across updates.
        obj.metadata.uid = existing.metadata.uid.clone();
        obj.metadata.creation_timestamp = existing.metadata.creation_timestamp.clone();
        obj.metadata.resource_version = self.next_rev();
        data.insert(key, obj.clone());
        self.snapshot(&data);
        let _ = self.bus.send(WatchEvent::Modified(obj.clone()));
        Ok(obj)
    }

    async fn delete(&self, kind: &str, namespace: &str, name: &str) -> Result<Object> {
        let key = Key {
            kind: kind.into(),
            namespace: namespace.into(),
            name: name.into(),
        };
        let mut data = self.data.write().unwrap();
        let removed = data.remove(&key).ok_or_else(|| StoreError::NotFound {
            kind: kind.into(),
            namespace: namespace.into(),
            name: name.into(),
        })?;
        self.snapshot(&data);
        drop(data);
        let _ = self.bus.send(WatchEvent::Deleted(removed.clone()));
        Ok(removed)
    }

    fn watch(&self, kind: &str) -> WatchStream {
        let kind = kind.to_string();
        let rx = self.bus.subscribe();
        let stream = BroadcastStream::new(rx)
            .filter_map(|e| e.ok())
            .filter(move |e| e.object().kind == kind);
        Box::pin(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource::Object;

    #[tokio::test]
    async fn crud_and_versioning() {
        let s = MemoryStore::new();
        let created = s.create(Object::new("App", "web")).await.unwrap();
        assert!(created.metadata.uid.is_some());
        assert_eq!(created.metadata.resource_version, 1);

        // duplicate create rejected
        assert!(s.create(Object::new("App", "web")).await.is_err());

        // get + list
        assert_eq!(s.get("App", "default", "web").await.unwrap().kind, "App");
        assert_eq!(s.list("App", None).await.unwrap().items.len(), 1);

        // update bumps rev; stale update conflicts
        let mut u = created.clone();
        u.metadata.labels.insert("tier".into(), "front".into());
        let updated = s.update(u.clone()).await.unwrap();
        assert_eq!(updated.metadata.resource_version, 2);
        assert!(s.update(u).await.is_err(), "stale rV must conflict");

        // delete
        s.delete("App", "default", "web").await.unwrap();
        assert!(s.get("App", "default", "web").await.is_err());
    }

    #[tokio::test]
    async fn persistence_survives_reopen() {
        let dir = std::env::temp_dir().join(format!("fleet-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");

        {
            let s = MemoryStore::open(path.clone());
            s.create(Object::new("App", "web")).await.unwrap();
            let mut api = s.create(Object::new("App", "api")).await.unwrap();
            api.spec = serde_json::json!({ "image": "api:1" });
            s.update(api).await.unwrap();
        }
        // Reopen from disk: state is intact, revision preserved.
        let s2 = MemoryStore::open(path.clone());
        let list = s2.list("App", None).await.unwrap();
        assert_eq!(list.items.len(), 2, "objects survived a restart");
        assert_eq!(
            s2.get("App", "default", "api").await.unwrap().spec["image"],
            "api:1"
        );
        assert!(list.resource_version >= 3, "revision counter persisted");
        // a new mutation continues from the persisted revision (monotonic)
        let n = s2.create(Object::new("App", "third")).await.unwrap();
        assert!(n.metadata.resource_version > 3);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn watch_receives_changes() {
        let s = MemoryStore::new();
        let mut w = s.watch("App");
        s.create(Object::new("App", "a")).await.unwrap();
        s.create(Object::new("Node", "n")).await.unwrap(); // different kind, filtered out
        let ev = tokio::time::timeout(std::time::Duration::from_secs(1), w.next())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(ev, WatchEvent::Added(o) if o.metadata.name == "a"));
    }
}
