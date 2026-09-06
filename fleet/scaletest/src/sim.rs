// SPDX-License-Identifier: MIT

//! The simulated fleet: many in-process fleet-agents, each as close to a real node as
//! practical. Every agent is a real `fleet_agent::run` reconcile loop with a mocked
//! runtime (running an app is a no-op) and **its own HTTP connections** (like a
//! separate machine). To reflect a real deployment, an agent's *reads* (reconcile) go
//! to one of the control-plane members (round-robin across voters + learners), while
//! its *writes* (registration) and *heartbeats* go to the leader.
//!
//! Agents use a poll-only store (reconcile on the resync tick) rather than an SSE watch
//! purely to avoid one OS thread per agent; the connection + request load on the
//! control plane is otherwise that of real, independent nodes.

use fleet_agent::{register_node, Heartbeat, MockRuntime, RemoteStore, Runtime};
use fleet_api::Store;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;

pub fn node_name(i: usize) -> String {
    format!("node-{i:05}")
}

pub struct Fleet {
    leader: String,
    reads: Vec<String>, // control-plane members to spread read traffic across
    resync: u64,
    handles: Vec<Option<JoinHandle<()>>>,
}

impl Fleet {
    pub fn new(leader: &str, reads: &[String], resync: u64) -> Self {
        Fleet {
            leader: leader.to_string(),
            reads: reads.to_vec(),
            resync,
            handles: Vec::new(),
        }
    }

    fn read_url(&self, idx: usize) -> String {
        self.reads[idx % self.reads.len()].clone()
    }

    /// Ramp `nodes` agents in, `batch` at a time with `delay` between batches.
    pub async fn ramp(&mut self, nodes: usize, batch: usize, delay: Duration) {
        let mut i = 0;
        while i < nodes {
            let end = (i + batch).min(nodes);
            // register the batch against the leader (parallel, on the blocking pool)
            let mut regs = Vec::new();
            for j in i..end {
                let (leader, name) = (self.leader.clone(), node_name(j));
                regs.push(tokio::task::spawn_blocking(move || {
                    register_retry(&leader, &name)
                }));
            }
            for r in regs {
                let _ = r.await;
            }
            for j in i..end {
                let h = spawn_agent(&self.leader, &self.read_url(j), j, self.resync);
                self.handles.push(Some(h));
            }
            i = end;
            if i < nodes {
                tokio::time::sleep(delay).await;
            }
        }
    }

    /// Point every agent at a DIFFERENT control plane and restart them there.
    ///
    /// For the disaster-recovery drill: the control plane the agents were talking to no
    /// longer exists, so they are stopped and restarted against the restored one. A real
    /// node would be repointed by its launchd plist (`--server`) and restarted; this is
    /// the in-process equivalent, and it exercises the same path — re-register, then
    /// reconcile against a cluster that has their Apps but has never seen them.
    pub async fn repoint(&mut self, leader: &str, reads: &[String]) {
        let n = self.handles.len();
        for h in self.handles.iter_mut() {
            if let Some(handle) = h.take() {
                handle.abort();
            }
        }
        self.handles.clear();
        self.leader = leader.to_string();
        self.reads = reads.to_vec();

        let mut regs = Vec::new();
        for j in 0..n {
            let (l, name) = (self.leader.clone(), node_name(j));
            regs.push(tokio::task::spawn_blocking(move || {
                register_retry(&l, &name)
            }));
        }
        for r in regs {
            let _ = r.await;
        }
        for j in 0..n {
            let h = spawn_agent(&self.leader, &self.read_url(j), j, self.resync);
            self.handles.push(Some(h));
        }
    }

    /// Stop the first `n` agents (simulate node failures) — they stop heartbeating.
    pub fn kill(&mut self, n: usize) {
        for h in self.handles.iter_mut().take(n) {
            if let Some(handle) = h.take() {
                handle.abort();
            }
        }
    }

    /// Bring the first `n` agents back (re-register + restart their loops). The
    /// re-registration runs in parallel (on the blocking pool) so a large recovery
    /// doesn't trickle back one blocking call at a time.
    pub async fn recover(&mut self, n: usize) {
        let idxs: Vec<usize> = (0..n.min(self.handles.len()))
            .filter(|&j| self.handles[j].is_none())
            .collect();
        let mut regs = Vec::new();
        for &j in &idxs {
            let (leader, name) = (self.leader.clone(), node_name(j));
            regs.push(tokio::task::spawn_blocking(move || {
                register_retry(&leader, &name)
            }));
        }
        for r in regs {
            let _ = r.await;
        }
        for j in idxs {
            self.handles[j] = Some(spawn_agent(&self.leader, &self.read_url(j), j, self.resync));
        }
    }
}

/// Register a node against the leader, retrying so a transient overload during a big
/// ramp doesn't silently drop it.
fn register_retry(leader: &str, name: &str) {
    for attempt in 0..5 {
        if register_node(leader, name, "127.0.0.1", None).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100 * (attempt + 1)));
    }
}

fn spawn_agent(leader: &str, read_url: &str, idx: usize, resync: u64) -> JoinHandle<()> {
    let (leader, read_url, name) = (leader.to_string(), read_url.to_string(), node_name(idx));
    tokio::spawn(async move {
        // stagger the first reconcile across the resync window so a batch doesn't all
        // hit the control plane at the same instant (real fleets don't thundering-herd)
        let jitter = (idx as u64 * 37) % (resync * 1000).max(1);
        tokio::time::sleep(Duration::from_millis(jitter)).await;

        // this agent's own connection pool (like a single real node: a couple of
        // connections, not a big default pool). Reads go to a (possibly learner) member,
        // heartbeats to the leader — both over this one agent's pool.
        let http = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(15))
            .max_idle_connections(2)
            .max_idle_connections_per_host(2)
            .build();
        let store: Arc<dyn Store> = Arc::new(RemoteStore::polling_with(&read_url, http.clone()));
        let rt: Arc<dyn Runtime> = Arc::new(MockRuntime::default());
        let hb_agent = http;
        let hb_url = format!("{leader}/heartbeat");
        let hb: Heartbeat = Arc::new(move |b: fleet_agent::Beat| {
            let (node, count, ips, ready) = (b.node, b.sandbox_count, b.sandbox_ips, b.ready);
            let _ = hb_agent.post(&hb_url).send_json(serde_json::json!({
                "node": node, "sandbox_count": count, "sandbox_ips": ips, "ready": ready,
            }));
        });
        fleet_agent::run(
            store,
            rt,
            name,
            Duration::from_secs(resync),
            hb,
            // Simulated nodes share no host paths.
            fleet_agent::HostPathPolicy::default(),
            // ... and hold no secrets: the scale test exercises placement and reconcile
            // volume, not the Secure Enclave (there is one SEP per machine, and these are
            // thousands of agents in one process).
            None,
        )
        .await;
    })
}
