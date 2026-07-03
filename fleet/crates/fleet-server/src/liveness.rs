//! In-memory node liveness (DESIGN §14). Heartbeats are high-churn (every node,
//! every tick) and must NOT hit the durable store — at 5K nodes that would be
//! thousands of Raft/disk writes per second. Agents POST `/heartbeat`; the control
//! plane records it here (a plain map), and the scheduler reads liveness from memory.
//! The durable `Node` record keeps only slow-changing data (capacity, address) and
//! is written on registration + on ready/not-ready transitions, not per tick.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone, Copy)]
pub struct Beat {
    pub last_seen: u64,
    pub sandbox_count: u64,
}

#[derive(Clone, Default)]
pub struct Liveness {
    inner: Arc<Mutex<HashMap<String, Beat>>>,
}

impl Liveness {
    pub fn record(&self, node: &str, sandbox_count: u64) {
        self.inner.lock().unwrap().insert(
            node.to_string(),
            Beat { last_seen: now(), sandbox_count },
        );
    }

    pub fn beat(&self, node: &str) -> Option<Beat> {
        self.inner.lock().unwrap().get(node).copied()
    }

    /// Fresh (< `timeout` seconds old) heartbeat for `node`?
    pub fn fresh(&self, node: &str, timeout: u64) -> bool {
        self.beat(node)
            .is_some_and(|b| now().saturating_sub(b.last_seen) < timeout)
    }
}
