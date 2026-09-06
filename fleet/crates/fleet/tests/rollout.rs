// SPDX-License-Identifier: MIT

//! Rolling updates end to end: the control plane's budget and the agents' execution,
//! driven against each other.
//!
//! Both halves have their own unit tests — the scheduler decides `status.rolling`, the
//! agent recreates exactly what it names. Neither can catch the two disagreeing, and they
//! disagree easily: they meet over replica *names* and over what a node reports about each
//! one, and a roll that stalls (or takes everything down at once) looks correct from
//! inside either half. This is the only place both run.
//!
//! The loop below is one cluster tick: schedule, reconcile every node, publish each node's
//! heartbeat. `fleet server --agent` runs exactly these three, just concurrently.

use fleet_agent::{health::Health, HostPathPolicy, MockRuntime, NetPolicy, Runtime, SandboxIp};
use fleet_api::kinds::{AppSpec, VolumeMount};
use fleet_api::{MemoryStore, Object, Store};
use fleet_server::liveness::{Liveness, Report};
use fleet_server::placement::SchedulerConfig;
use std::collections::BTreeSet;
use std::sync::Arc;

/// A cluster of in-memory nodes, each with a mock runtime and the per-node state a real
/// agent keeps across reconciles (IP assignments, probe history).
struct Cluster {
    store: Arc<dyn Store>,
    live: Liveness,
    nodes: Vec<Node>,
    vol_root: std::path::PathBuf,
}

struct Node {
    name: String,
    rt: MockRuntime,
    ip: SandboxIp,
    pol: NetPolicy,
    hp: Health,
}

/// A volume root of this cluster's own. `reconcile` provisions per-replica directories
/// under it for any App that declares a volume, and reclaims what nothing covers — so two
/// clusters (two tests, in parallel) must never share one.
fn vol_root(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("fleet-rollout-{}-{tag}", std::process::id()))
}

impl Cluster {
    async fn new(tag: &str, names: &[&str]) -> Self {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let mut nodes = Vec::new();
        for n in names {
            let mut obj = Object::new("Node", n);
            // Capacity + a fresh heartbeat, so the scheduler treats it as ready from the
            // first pass (before any agent has reported).
            obj.status = serde_json::json!({
                "ready": true, "cpu_cores": 64.0, "memory_bytes": 64u64 << 30,
                "heartbeat": std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
            });
            store.create(obj).await.unwrap();
            nodes.push(Node {
                name: n.to_string(),
                rt: MockRuntime::default(),
                ip: SandboxIp::new(),
                pol: NetPolicy::new(),
                hp: Health::default(),
            });
        }
        let vol_root = vol_root(tag);
        let _ = std::fs::remove_dir_all(&vol_root);
        Cluster {
            store,
            live: Liveness::default(),
            nodes,
            vol_root,
        }
    }

    /// One cluster tick: the control plane decides, every node acts, every node reports.
    async fn tick(&mut self) {
        fleet_server::scheduler::schedule(&self.store, &self.live, &SchedulerConfig::default())
            .await
            .unwrap();
        for n in &mut self.nodes {
            let r = fleet_agent::reconcile(
                &self.store,
                &n.rt,
                &n.name,
                &mut n.ip,
                &mut n.pol,
                &mut n.hp,
                &self.vol_root,
                &HostPathPolicy::default(),
                None,
            )
            .await
            .unwrap();
            self.live.record_report(
                &n.name,
                Report {
                    sandbox_count: n.rt.list().await.len() as u64,
                    ready: n.hp.ready_list().into_iter().collect(),
                    updated: r.updated,
                    stale: r.stale,
                    ..Default::default()
                },
            );
        }
    }

    async fn app(&self, name: &str, spec: AppSpec) {
        let obj = Object::new("App", name).with_spec(&spec);
        match self.store.get("App", "default", name).await {
            Ok(mut cur) => {
                cur.spec = obj.spec;
                self.store.update(cur).await.unwrap();
            }
            Err(_) => {
                self.store.create(obj).await.unwrap();
            }
        }
    }

    /// Every sandbox running across the cluster, as (replica, image).
    async fn running(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for n in &self.nodes {
            for r in n.rt.list().await {
                out.push((r.name, r.image));
            }
        }
        out.sort();
        out
    }

    async fn on_image(&self, image: &str) -> usize {
        self.running()
            .await
            .iter()
            .filter(|(_, i)| i == image)
            .count()
    }

    async fn app_status(&self, name: &str) -> Object {
        self.store.get("App", "default", name).await.unwrap()
    }
}

fn spec(image: &str, replicas: u32) -> AppSpec {
    AppSpec {
        image: image.into(),
        replicas,
        ..Default::default()
    }
}

/// The default budget across three nodes: one replica at a time, cluster-wide. The whole
/// point of moving the decision to the control plane is that three nodes each holding an
/// outdated replica do not each spend "one unavailable" independently.
#[tokio::test]
async fn a_roll_across_nodes_never_drops_more_than_the_budget() {
    let mut c = Cluster::new("budget", &["a", "b", "c"]).await;
    c.app("web", spec("web:1", 3)).await;
    for _ in 0..4 {
        c.tick().await;
    }
    assert_eq!(c.on_image("web:1").await, 3, "initial deploy converged");

    c.app("web", spec("web:2", 3)).await;
    let mut low_water = usize::MAX;
    for _ in 0..24 {
        c.tick().await;
        low_water = low_water.min(c.running().await.len());
    }
    assert_eq!(c.on_image("web:2").await, 3, "the roll finished");
    assert_eq!(
        low_water, 2,
        "exactly one replica down at a time across the whole cluster"
    );
    let app = c.app_status("web").await;
    assert_eq!(app.status["updatedReplicas"], 3);
    assert!(app.rolling().is_empty(), "nothing left authorized");
}

/// `max_surge: 1, max_unavailable: 0` — the replacement is up before anything goes down,
/// so the cluster never serves fewer than `replicas`.
#[tokio::test]
async fn max_surge_rolls_without_ever_dipping_below_the_replica_count() {
    let mut c = Cluster::new("surge", &["a", "b"]).await;
    let surging = |image: &str| AppSpec {
        max_surge: Some(1),
        max_unavailable: Some(0),
        ..spec(image, 2)
    };
    c.app("web", surging("web:1")).await;
    for _ in 0..4 {
        c.tick().await;
    }
    assert_eq!(c.running().await.len(), 2, "no headroom outside a roll");

    c.app("web", surging("web:2")).await;
    let (mut low, mut high) = (usize::MAX, 0);
    for _ in 0..24 {
        c.tick().await;
        let n = c.running().await.len();
        low = low.min(n);
        high = high.max(n);
    }
    assert_eq!(c.on_image("web:2").await, 2, "the roll finished");
    assert_eq!(low, 2, "capacity never dipped below the replica count");
    assert_eq!(high, 3, "and one extra replica carried the roll");
    assert_eq!(
        c.running().await.len(),
        2,
        "the headroom is withdrawn once the roll is over"
    );
    assert_eq!(
        c.app_status("web").await.placement().len(),
        2,
        "and so is its placement"
    );
}

/// A canary stops the roll partway and `fleet rollout promote` (spec.canary = 100) is what
/// releases it. Until then the remaining replicas keep the sandbox they have.
#[tokio::test]
async fn a_canary_stops_the_roll_until_it_is_promoted() {
    let mut c = Cluster::new("canary", &["a", "b"]).await;
    let canaried = |image: &str| AppSpec {
        canary: Some(50), // 2 of 4
        ..spec(image, 4)
    };
    c.app("web", canaried("web:1")).await;
    for _ in 0..6 {
        c.tick().await;
    }
    assert_eq!(c.on_image("web:1").await, 4);

    c.app("web", canaried("web:2")).await;
    for _ in 0..20 {
        c.tick().await;
    }
    assert_eq!(c.on_image("web:2").await, 2, "half rolled");
    assert_eq!(c.on_image("web:1").await, 2, "half held back");
    // The canary is a rate limit on the roll, not a partial deploy: the App is still
    // short of its desired state, and the status says so.
    assert_eq!(c.app_status("web").await.status["updatedReplicas"], 2);

    // Promote.
    let mut app = c.app_status("web").await;
    app.spec["canary"] = serde_json::json!(100);
    c.store.update(app).await.unwrap();
    for _ in 0..20 {
        c.tick().await;
    }
    assert_eq!(c.on_image("web:2").await, 4, "promotion released the rest");
}

/// The rolling-update machinery must not fire when nothing changed — a stable App writes
/// no `rolling`, and its sandboxes are never recreated. (An always-rolling agent is the
/// classic way a spec-hash bug shows up: the cluster looks healthy and restarts for ever.)
#[tokio::test]
async fn a_stable_app_is_never_rolled() {
    let mut c = Cluster::new("stable", &["a", "b"]).await;
    c.app(
        "web",
        AppSpec {
            // A volume mount and env: the parts of the spec hash a node resolves itself,
            // and so the parts most likely to differ from one pass to the next.
            env: vec!["FOO=1".into()],
            volumes: vec![VolumeMount {
                name: "data".into(),
                env: Some("DATA".into()),
                ..Default::default()
            }],
            ..spec("web:1", 3)
        },
    )
    .await;
    for _ in 0..6 {
        c.tick().await;
    }
    let first: BTreeSet<String> = c.running().await.into_iter().map(|(n, _)| n).collect();
    assert_eq!(first.len(), 3);
    let starts: usize = {
        let mut n = 0;
        for node in &c.nodes {
            n += node.rt.started().len();
        }
        n
    };
    for _ in 0..10 {
        c.tick().await;
        assert!(
            c.app_status("web").await.rolling().is_empty(),
            "a stable App authorizes no roll"
        );
    }
    let after: usize = {
        let mut n = 0;
        for node in &c.nodes {
            n += node.rt.started().len();
        }
        n
    };
    assert_eq!(starts, after, "no sandbox was recreated");
    let _ = std::fs::remove_dir_all(&c.vol_root);
}
