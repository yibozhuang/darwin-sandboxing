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

/// The measured-usage wire shapes, defined once in `fleet_api` beside the statuses they
/// are published in (`AppStatus.usage`, `NodeStatus.used`) — so the control plane and the
/// generated API types cannot disagree about them. Both derive `Deserialize` with
/// defaults, so an agent that stops sending a field degrades rather than failing to parse.
pub use fleet_api::kinds::{NodeUsage, SandboxUsage};

#[derive(Clone, Default)]
struct NodeLive {
    last_seen: u64,
    sandbox_count: u64,
    sandbox_ips: BTreeMap<String, String>, // sandbox name -> overlay IP
    ready: std::collections::BTreeSet<String>, // replicas passing their health check
    /// Measured consumption per sandbox, as of the last heartbeat. In memory only, like
    /// everything else here: this is the highest-churn data in the cluster.
    usage: BTreeMap<String, SandboxUsage>,
}

#[derive(Clone, Default)]
pub struct Liveness {
    inner: Arc<Mutex<HashMap<String, NodeLive>>>,
}

impl Liveness {
    /// Record a beat that carries no usage — an older agent, or a caller that has none.
    ///
    /// Kept at four arguments because most callers genuinely have nothing to say about
    /// usage, and making every one of them pass an empty map would be noise that hides
    /// the callers that do.
    pub fn record(
        &self,
        node: &str,
        sandbox_count: u64,
        sandbox_ips: BTreeMap<String, String>,
        ready: std::collections::BTreeSet<String>,
    ) {
        self.record_with_usage(node, sandbox_count, sandbox_ips, ready, BTreeMap::new());
    }

    /// Record a beat including what each sandbox is measured to be using.
    pub fn record_with_usage(
        &self,
        node: &str,
        sandbox_count: u64,
        sandbox_ips: BTreeMap<String, String>,
        ready: std::collections::BTreeSet<String>,
        usage: BTreeMap<String, SandboxUsage>,
    ) {
        self.inner.lock().unwrap().insert(
            node.to_string(),
            NodeLive {
                last_seen: now(),
                sandbox_count,
                sandbox_ips,
                ready,
                usage,
            },
        );
    }

    /// Take the lock ONCE and answer many questions under it.
    ///
    /// Every accessor below is a point lookup that locks, reads a few bytes, and unlocks.
    /// That is fine for one question and wrong for a list: enriching a response asks per
    /// node *and*, since usage became per-replica, per replica — so a list of 120 Apps
    /// with 100 replicas each took twelve thousand acquisitions of the one mutex that
    /// every node in the cluster needs in order to record its heartbeat. Recording a
    /// heartbeat is what keeps a node marked ready, so a caller merely *reading* a large
    /// list could delay heartbeats enough to have nodes declared dead and their replicas
    /// rescheduled.
    ///
    /// The work done under the lock is the same handful of hash lookups either way; this
    /// just stops paying for the lock between each of them. Hold it for a bounded scan
    /// and drop it — never across an await, and never around serialization.
    ///
    /// **Do not call a [`Liveness`] accessor while a view is alive.** They delegate here,
    /// and the mutex is not reentrant, so the second acquisition deadlocks the thread —
    /// a hang, not an error. Use the view's own methods for every lookup in the scan.
    pub fn read(&self) -> View<'_> {
        View(self.inner.lock().unwrap())
    }

    /// What `node` last reported using, summed over its sandboxes.
    ///
    /// `None` when the node has never reported usage — an older agent, or one whose
    /// runtime cannot measure. That is deliberately distinct from `Some(zero)`, which
    /// means "measured, and idle".
    pub fn node_usage(&self, node: &str) -> Option<NodeUsage> {
        self.read().node_usage(node)
    }

    /// One sandbox's reported usage, for a per-replica view.
    pub fn sandbox_usage(&self, node: &str, sandbox: &str) -> Option<SandboxUsage> {
        self.read().sandbox_usage(node, sandbox)
    }

    pub fn beat(&self, node: &str) -> Option<Beat> {
        self.read().beat(node)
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

/// A held read lock over the liveness map — see [`Liveness::read`].
///
/// The single-question accessors on [`Liveness`] are thin wrappers over these, so there
/// is one implementation of each answer and a bulk caller cannot drift from a point one.
pub struct View<'a>(std::sync::MutexGuard<'a, HashMap<String, NodeLive>>);

impl View<'_> {
    pub fn node_usage(&self, node: &str) -> Option<NodeUsage> {
        let live = self.0.get(node)?;
        if live.usage.is_empty() {
            return None;
        }
        let mut out = NodeUsage::default();
        for u in live.usage.values() {
            out.memory_bytes = out.memory_bytes.saturating_add(u.memory_bytes);
            if let Some(p) = u.cpu_percent {
                out.cpu_percent += p;
                out.sampled += 1;
            }
        }
        Some(out)
    }

    pub fn sandbox_usage(&self, node: &str, sandbox: &str) -> Option<SandboxUsage> {
        self.0.get(node)?.usage.get(sandbox).copied()
    }

    pub fn beat(&self, node: &str) -> Option<Beat> {
        self.0.get(node).map(|n| Beat {
            last_seen: n.last_seen,
            sandbox_count: n.sandbox_count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(n: u64) -> BTreeMap<String, SandboxUsage> {
        (0..n)
            .map(|i| {
                (
                    format!("web-{i}"),
                    SandboxUsage {
                        cpu_percent: Some(100.0),
                        memory_bytes: 1000,
                        processes: 2,
                    },
                )
            })
            .collect()
    }

    /// A bulk reader must answer exactly what the single-question accessors do — they are
    /// wrappers over the same code, and this is what keeps that true if one is edited.
    #[test]
    fn the_view_and_the_point_lookups_agree() {
        let l = Liveness::default();
        l.record_with_usage("node-a", 3, BTreeMap::new(), Default::default(), usage(3));

        // Resolved BEFORE the view is taken: the accessors delegate to `read`, and the
        // mutex is not reentrant, so calling one while holding a view deadlocks. (That
        // is not hypothetical — the first draft of this test did exactly that and hung.)
        let point = (
            l.node_usage("node-a"),
            l.sandbox_usage("node-a", "web-1"),
            l.beat("node-a").map(|b| b.sandbox_count),
        );

        let v = l.read();
        assert_eq!(v.node_usage("node-a"), point.0);
        assert_eq!(v.sandbox_usage("node-a", "web-1"), point.1);
        assert_eq!(v.beat("node-a").map(|b| b.sandbox_count), point.2);
        assert_eq!(v.node_usage("ghost"), None);
        assert_eq!(v.sandbox_usage("node-a", "nope"), None);
    }

    /// Recording a heartbeat is what keeps a node marked ready. A reader enriching a
    /// large list must therefore not be able to sit on the lock indefinitely — with a
    /// view held, a `record` from another thread must still land promptly once the
    /// reader's bounded scan is done.
    #[test]
    fn a_reader_does_not_block_heartbeats_for_long() {
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let l = Arc::new(Liveness::default());
        l.record_with_usage("node-a", 1, BTreeMap::new(), Default::default(), usage(1));

        let writer = {
            let l = Arc::clone(&l);
            std::thread::spawn(move || {
                let t = Instant::now();
                l.record_with_usage("node-b", 1, BTreeMap::new(), Default::default(), usage(1));
                t.elapsed()
            })
        };

        // The reader's scan is bounded work under the lock, not an await or an I/O.
        {
            let v = l.read();
            let _ = v.node_usage("node-a");
        }

        let waited = writer.join().unwrap();
        assert!(
            waited < Duration::from_secs(1),
            "a heartbeat waited {waited:?} on a reader"
        );
        assert!(l.beat("node-b").is_some(), "and it was recorded");
    }
}
