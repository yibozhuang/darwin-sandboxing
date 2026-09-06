// SPDX-License-Identifier: MIT

//! Raft log storage: replicated entries in memory, persisted **append-only** to disk.
//! Appends write only the new entries (O(new)) so a write burst — thousands of nodes
//! registering — doesn't rewrite the whole log each time (that was O(n²)). The rare
//! truncate (log conflict) and purge (post-snapshot compaction) paths rewrite the file;
//! vote/committed/purge-point live in a tiny sibling metadata file.

use super::{NodeId, TypeConfig};
use openraft::storage::{LogFlushed, LogState, RaftLogStorage};
use openraft::{Entry, LogId, OptionalSend, RaftLogReader, StorageError, Vote};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::io::{BufRead, Write};
use std::ops::RangeBounds;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Small, frequently-updated metadata (vote/committed/purge point) kept in its own file.
#[derive(Default, Serialize, Deserialize)]
struct Meta {
    last_purged: Option<LogId<NodeId>>,
    committed: Option<LogId<NodeId>>,
    vote: Option<Vote<NodeId>>,
}

#[derive(Debug, Default)]
struct Inner {
    last_purged: Option<LogId<NodeId>>,
    log: BTreeMap<u64, Entry<TypeConfig>>,
    committed: Option<LogId<NodeId>>,
    vote: Option<Vote<NodeId>>,
    path: Option<PathBuf>, // metadata file; entries live alongside it (.entries)
}

impl Inner {
    fn entries_path(&self) -> Option<PathBuf> {
        self.path.as_ref().map(|p| p.with_extension("entries"))
    }

    /// Persist the small metadata (O(1)).
    fn save_meta(&self) {
        let Some(path) = &self.path else { return };
        let meta = Meta {
            last_purged: self.last_purged,
            committed: self.committed,
            vote: self.vote,
        };
        if let Ok(bytes) = serde_json::to_vec(&meta) {
            let tmp = path.with_extension("mtmp");
            if std::fs::write(&tmp, &bytes).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }

    /// Append new entries to the log file (O(new)) — the hot path. Each entry is one
    /// JSON line; the file grows until a purge/truncate rewrites it.
    fn append_entries(&self, new: &[Entry<TypeConfig>]) {
        let Some(ep) = self.entries_path() else {
            return;
        };
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&ep)
        {
            for e in new {
                if let Ok(mut line) = serde_json::to_vec(e) {
                    line.push(b'\n');
                    let _ = f.write_all(&line);
                }
            }
            let _ = f.flush();
        }
    }

    /// Rewrite the whole entries file from the in-memory log (O(n)) — only on the rare
    /// truncate (log conflict) / purge (post-snapshot compaction) paths.
    fn rewrite_entries(&self) {
        let Some(ep) = self.entries_path() else {
            return;
        };
        let tmp = ep.with_extension("etmp");
        if let Ok(mut f) = std::fs::File::create(&tmp) {
            for e in self.log.values() {
                if let Ok(mut line) = serde_json::to_vec(e) {
                    line.push(b'\n');
                    if f.write_all(&line).is_err() {
                        return;
                    }
                }
            }
            let _ = f.flush();
            let _ = std::fs::rename(&tmp, &ep);
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct LogStore {
    inner: Arc<Mutex<Inner>>,
}

impl LogStore {
    /// Open a durable log at `path`, loading metadata + the append-only entries file.
    pub fn open(path: PathBuf) -> Self {
        let meta: Meta = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let entries_path = path.with_extension("entries");
        let mut log = BTreeMap::new();
        if let Ok(f) = std::fs::File::open(&entries_path) {
            for line in std::io::BufReader::new(f).lines().map_while(Result::ok) {
                if line.is_empty() {
                    continue;
                }
                if let Ok(e) = serde_json::from_str::<Entry<TypeConfig>>(&line) {
                    log.insert(e.log_id.index, e);
                }
            }
        }
        let inner = Inner {
            last_purged: meta.last_purged,
            committed: meta.committed,
            vote: meta.vote,
            log,
            path: Some(path),
        };
        LogStore {
            inner: Arc::new(Mutex::new(inner)),
        }
    }
}

impl RaftLogReader<TypeConfig> for LogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<TypeConfig>>, StorageError<NodeId>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.log.range(range).map(|(_, v)| v.clone()).collect())
    }
}

impl RaftLogStorage<TypeConfig> for LogStore {
    type LogReader = Self;

    async fn read_vote(&mut self) -> Result<Option<Vote<NodeId>>, StorageError<NodeId>> {
        Ok(self.inner.lock().unwrap().vote)
    }

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>, StorageError<NodeId>> {
        let inner = self.inner.lock().unwrap();
        let last = inner
            .log
            .iter()
            .next_back()
            .map(|(_, e)| e.log_id)
            .or(inner.last_purged);
        Ok(LogState {
            last_purged_log_id: inner.last_purged,
            last_log_id: last,
        })
    }

    async fn save_vote(&mut self, vote: &Vote<NodeId>) -> Result<(), StorageError<NodeId>> {
        let mut inner = self.inner.lock().unwrap();
        inner.vote = Some(*vote);
        inner.save_meta();
        Ok(())
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<NodeId>>,
    ) -> Result<(), StorageError<NodeId>> {
        let mut inner = self.inner.lock().unwrap();
        inner.committed = committed;
        inner.save_meta();
        Ok(())
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<NodeId>>, StorageError<NodeId>> {
        Ok(self.inner.lock().unwrap().committed)
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<TypeConfig>,
    ) -> Result<(), StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<TypeConfig>> + OptionalSend,
    {
        {
            let mut inner = self.inner.lock().unwrap();
            let new: Vec<Entry<TypeConfig>> = entries.into_iter().collect();
            for e in &new {
                inner.log.insert(e.log_id.index, e.clone());
            }
            inner.append_entries(&new);
        }
        callback.log_io_completed(Ok(()));
        Ok(())
    }

    async fn truncate(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        let mut inner = self.inner.lock().unwrap();
        inner.log.split_off(&log_id.index);
        inner.rewrite_entries();
        Ok(())
    }

    async fn purge(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        let mut inner = self.inner.lock().unwrap();
        inner.last_purged = Some(log_id);
        let keys: Vec<u64> = inner.log.range(..=log_id.index).map(|(k, _)| *k).collect();
        for k in keys {
            inner.log.remove(&k);
        }
        inner.rewrite_entries();
        inner.save_meta();
        Ok(())
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }
}
