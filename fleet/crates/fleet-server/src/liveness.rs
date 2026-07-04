//! In-memory node liveness. Heartbeats are high-churn (every node,
//! every tick) and must NOT hit the durable store — at 5K nodes that would be
//! thousands of Raft/disk writes per second. Agents POST `/heartbeat`; the control
//! plane records it here (a plain map), and the scheduler reads liveness from memory.
//! The durable `Node` record keeps only slow-changing data (capacity, address) and
//! is written on registration + on ready/not-ready transitions, not per tick.
//!
//! The heartbeat also carries each node's sandbox → overlay-IP map (bounded by
//! sandboxes-per-node), so the service controller can build endpoints from the
//! routable per-sandbox IPs without per-sandbox durable objects.

use std::collections::{BTreeMap, HashMap};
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
struct NodeLive {
    last_seen: u64,
    sandbox_count: u64,
    sandbox_ips: BTreeMap<String, String>, // sandbox name -> overlay IP
    ready: std::collections::BTreeSet<String>, // replicas passing their health check
}

#[derive(Clone, Default)]
pub struct Liveness {
    inner: Arc<Mutex<HashMap<String, NodeLive>>>,
}

impl Liveness {
    pub fn record(
        &self,
        node: &str,
        sandbox_count: u64,
        sandbox_ips: BTreeMap<String, String>,
        ready: std::collections::BTreeSet<String>,
    ) {
        self.inner.lock().unwrap().insert(
            node.to_string(),
            NodeLive {
                last_seen: now(),
                sandbox_count,
                sandbox_ips,
                ready,
            },
        );
    }

    pub fn beat(&self, node: &str) -> Option<Beat> {
        self.inner.lock().unwrap().get(node).map(|n| Beat {
            last_seen: n.last_seen,
            sandbox_count: n.sandbox_count,
        })
    }

    /// Fresh (< `timeout` seconds old) heartbeat for `node`?
    pub fn fresh(&self, node: &str, timeout: u64) -> bool {
        self.beat(node)
            .is_some_and(|b| now().saturating_sub(b.last_seen) < timeout)
    }

    /// The overlay IP a `node` reported for one of its sandboxes, if any.
    pub fn sandbox_ip(&self, node: &str, sandbox: &str) -> Option<String> {
        self.inner
            .lock()
            .unwrap()
            .get(node)
            .and_then(|n| n.sandbox_ips.get(sandbox).cloned())
    }

    /// Did `node` report `sandbox` as passing its health check this heartbeat?
    pub fn replica_ready(&self, node: &str, sandbox: &str) -> bool {
        self.inner
            .lock()
            .unwrap()
            .get(node)
            .is_some_and(|n| n.ready.contains(sandbox))
    }

    /// Total sandboxes across all nodes, from live heartbeats. The `fleet_sandboxes`
    /// metric reads this rather than Node.status, since the scheduler no longer writes
    /// sandbox_count to the store on every change (that would be a write per sandbox
    /// churn across every node — see scheduler).
    pub fn total_sandboxes(&self) -> u64 {
        self.inner
            .lock()
            .unwrap()
            .values()
            .map(|n| n.sandbox_count)
            .sum()
    }
}
