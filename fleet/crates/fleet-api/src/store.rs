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

/// In-memory store: a sorted map + a broadcast bus for watches. Not durable;
/// swapped for the Raft-backed store in P2. Historical replay ("watch since rV")
/// arrives with the Raft change log — this backend tails live changes only.
pub struct MemoryStore {
    data: RwLock<BTreeMap<Key, Object>>,
    rev: AtomicU64,
    bus: broadcast::Sender<WatchEvent>,
}

impl Default for MemoryStore {
    fn default() -> Self {
        let (bus, _) = broadcast::channel(1024);
        MemoryStore {
            data: RwLock::new(BTreeMap::new()),
            rev: AtomicU64::new(0),
            bus,
        }
    }
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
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
        let _ = self.bus.send(WatchEvent::Modified(obj.clone()));
        Ok(obj)
    }

    async fn delete(&self, kind: &str, namespace: &str, name: &str) -> Result<Object> {
        let key = Key {
            kind: kind.into(),
            namespace: namespace.into(),
            name: name.into(),
        };
        let removed =
            self.data
                .write()
                .unwrap()
                .remove(&key)
                .ok_or_else(|| StoreError::NotFound {
                    kind: kind.into(),
                    namespace: namespace.into(),
                    name: name.into(),
                })?;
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
