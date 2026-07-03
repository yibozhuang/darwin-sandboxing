//! fleet-agent — the node component. Its job: make the set of sandboxes actually
//! running on this node match the desired `App`s (the reconcile loop), and report
//! status back. The runtime is abstracted behind [`Runtime`] so the reconcile
//! *logic* is testable without root/dsbx; the real backend (`KegRuntime`, wrapping
//! keg::instance + dsbx) is the next increment. In P1 the agent runs in-process
//! against the shared store; in P3 it becomes a remote gRPC client.

use async_trait::async_trait;
use fleet_api::kinds::AppSpec;
use fleet_api::Store;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

mod keg_runtime;
mod net;
mod remote;
pub use keg_runtime::KegRuntime;
pub use net::{Assignment, NetManager, NetRef};
pub use remote::{register_node, RemoteStore};

/// The desired identity of a single sandbox (one replica of an App).
#[derive(Debug, Clone, PartialEq)]
pub struct SandboxSpec {
    pub name: String, // "<app>-<replica>"
    pub app: String,
    pub namespace: String,
    pub image: String,
    pub env: Vec<String>,
    /// Dedicated uid for network isolation (assigned when the App is on a Network).
    pub uid: Option<u32>,
}

/// A sandbox the runtime currently has on this node.
#[derive(Debug, Clone, PartialEq)]
pub struct Running {
    pub name: String,
    pub app: String,
    pub ready: bool,
}

/// What a node runtime must do. `KegRuntime` implements this over keg::instance;
/// `MockRuntime` (tests) implements it in memory.
#[async_trait]
pub trait Runtime: Send + Sync {
    async fn list(&self) -> Vec<Running>;
    async fn start(&self, spec: &SandboxSpec) -> anyhow::Result<()>;
    async fn stop(&self, name: &str) -> anyhow::Result<()>;
}

/// Read an App's `status.placement` ({replica-name → node-name}) written by the
/// scheduler.
fn placement(app: &fleet_api::Object) -> BTreeMap<String, String> {
    app.status
        .get("placement")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default()
}

/// Make **this node's** running sandboxes match the replicas the scheduler placed
/// here, and report the node's sandbox count. Idempotent. The scheduler (control
/// plane) owns App placement + status; the agent only runs its share and owns its
/// own Node's status — so there are no multi-writer conflicts across nodes.
pub async fn reconcile(
    store: &Arc<dyn Store>,
    rt: &dyn Runtime,
    node: &str,
    net: &mut NetManager,
) -> anyhow::Result<usize> {
    let apps = store.list("App", None).await?;
    let running = rt.list().await;
    let mut actions = 0;

    // Network CIDRs allocated by the control plane (network name -> "127.30.k.0/24").
    let cidrs: BTreeMap<String, String> = store
        .list("Network", None)
        .await?
        .items
        .iter()
        .filter_map(|n| {
            Some((
                n.metadata.name.clone(),
                n.status.get("cidr")?.as_str()?.to_string(),
            ))
        })
        .collect();

    // Replicas the scheduler assigned to this node -> how to run them, plus each
    // one's networks (for isolation).
    let mut desired: BTreeMap<String, SandboxSpec> = BTreeMap::new();
    let mut desired_nets: BTreeMap<String, Vec<NetRef>> = BTreeMap::new();
    for app in &apps.items {
        let spec: AppSpec = serde_json::from_value(app.spec.clone()).unwrap_or_default();
        for (replica, home) in placement(app) {
            if home != node {
                continue;
            }
            desired.insert(
                replica.clone(),
                SandboxSpec {
                    name: replica.clone(),
                    app: app.metadata.name.clone(),
                    namespace: app.metadata.namespace.clone(),
                    image: spec.image.clone(),
                    env: spec.env.clone(),
                    uid: None,
                },
            );
            let nets: Vec<NetRef> = spec
                .networks
                .iter()
                .filter_map(|n| {
                    cidrs.get(n).map(|c| NetRef {
                        network: n.clone(),
                        cidr: c.clone(),
                    })
                })
                .collect();
            if !nets.is_empty() {
                desired_nets.insert(replica, nets);
            }
        }
    }

    // Allocate + program network isolation (root; no-op otherwise), then stamp each
    // networked sandbox with its dedicated uid + IP env so it runs isolated.
    net.reconcile_alloc(&desired_nets);
    if let Err(e) = net.apply() {
        tracing::warn!("applying network isolation: {e:#}");
    }
    for (name, spec) in desired.iter_mut() {
        if let Some(a) = net.assignment(name) {
            spec.uid = Some(a.uid);
            if let Some(ip) = a.ips.values().next() {
                spec.env.push(format!("KEG_IP={ip}"));
            }
            for (netn, ip) in &a.ips {
                spec.env.push(format!("KEG_IP_{}={ip}", netn.to_uppercase().replace('-', "_")));
            }
        }
    }

    let have: HashSet<&str> = running.iter().map(|r| r.name.as_str()).collect();
    for (name, spec) in &desired {
        if !have.contains(name.as_str()) {
            rt.start(spec).await?;
            actions += 1;
        }
    }
    // stop anything running here that isn't assigned here anymore (moved / removed)
    for r in &running {
        if !desired.contains_key(&r.name) {
            rt.stop(&r.name).await?;
            actions += 1;
        }
    }

    // Heartbeat + report this node's sandbox count on its own Node object (single
    // writer). The heartbeat advances each cycle so the scheduler can detect a dead
    // node (stale heartbeat) and reschedule its replicas. Bounded by the tick, so
    // this is a heartbeat cadence, not a hot loop.
    let count = rt.list().await.len() as u64;
    if let Ok(mut n) = store.get("Node", "default", node).await {
        n.status["sandbox_count"] = serde_json::json!(count);
        n.status["ready"] = serde_json::json!(true);
        n.status["heartbeat"] = serde_json::json!(now_secs());
        let _ = store.update(n).await;
    }
    Ok(actions)
}

/// Seconds since the Unix epoch.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Run the reconcile loop: react to App changes immediately, and resync on a tick
/// (belt-and-suspenders against missed events / crashes).
pub async fn run(store: Arc<dyn Store>, rt: Arc<dyn Runtime>, node: String, resync: std::time::Duration) {
    use futures::StreamExt;
    let mut watch = store.watch("App");
    let mut tick = tokio::time::interval(resync);
    let mut net = NetManager::new();
    tracing::info!(node = %node, "agent reconcile loop started");
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            ev = watch.next() => {
                if ev.is_none() { tracing::warn!("App watch closed; stopping reconcile loop"); break; }
            }
        }
        match reconcile(&store, rt.as_ref(), &node, &mut net).await {
            Ok(n) if n > 0 => tracing::info!(node = %node, actions = n, "reconciled"),
            Ok(_) => {}
            Err(e) => tracing::warn!("reconcile error: {e:#}"),
        }
    }
    net.teardown();
}

/// In-memory runtime for tests: tracks a set of "running" sandboxes.
#[derive(Default)]
pub struct MockRuntime {
    running: std::sync::Mutex<Vec<Running>>,
}

#[async_trait]
impl Runtime for MockRuntime {
    async fn list(&self) -> Vec<Running> {
        self.running.lock().unwrap().clone()
    }
    async fn start(&self, spec: &SandboxSpec) -> anyhow::Result<()> {
        self.running.lock().unwrap().push(Running {
            name: spec.name.clone(),
            app: spec.app.clone(),
            ready: true,
        });
        Ok(())
    }
    async fn stop(&self, name: &str) -> anyhow::Result<()> {
        self.running.lock().unwrap().retain(|r| r.name != name);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_api::{kinds::AppSpec, MemoryStore, Object};

    async fn ensure_node(store: &Arc<dyn Store>, name: &str) {
        if store.get("Node", "default", name).await.is_err() {
            let mut n = Object::new("Node", name);
            n.status = serde_json::json!({ "ready": true, "sandbox_count": 0 });
            store.create(n).await.unwrap();
        }
    }

    /// Create/update an App whose replicas are all placed on `node` (as the
    /// scheduler would).
    async fn place_app(store: &Arc<dyn Store>, name: &str, replicas: u32, node: &str) {
        let placement: BTreeMap<String, String> = (0..replicas)
            .map(|i| (format!("{name}-{i}"), node.to_string()))
            .collect();
        let mut obj = Object::new("App", name).with_spec(&AppSpec {
            image: format!("{name}:1"),
            replicas,
            ..Default::default()
        });
        obj.status = serde_json::json!({ "replicas": replicas, "placement": placement });
        if let Ok(mut cur) = store.get("App", "default", name).await {
            cur.spec = obj.spec;
            cur.status = obj.status;
            store.update(cur).await.unwrap();
        } else {
            store.create(obj).await.unwrap();
        }
    }

    #[tokio::test]
    async fn reconcile_runs_placed_replicas_and_cleans_orphans() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let rt = MockRuntime::default();
        ensure_node(&store, "node-a").await;

        place_app(&store, "web", 2, "node-a").await;
        reconcile(&store, &rt, "node-a", &mut NetManager::new()).await.unwrap();
        assert_eq!(rt.list().await.len(), 2);

        place_app(&store, "web", 3, "node-a").await;
        reconcile(&store, &rt, "node-a", &mut NetManager::new()).await.unwrap();
        assert_eq!(rt.list().await.len(), 3);

        place_app(&store, "web", 1, "node-a").await;
        reconcile(&store, &rt, "node-a", &mut NetManager::new()).await.unwrap();
        assert_eq!(rt.list().await.len(), 1);

        store.delete("App", "default", "web").await.unwrap();
        reconcile(&store, &rt, "node-a", &mut NetManager::new()).await.unwrap();
        assert_eq!(rt.list().await.len(), 0);
    }

    #[tokio::test]
    async fn agent_runs_only_replicas_placed_on_it() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let rt = MockRuntime::default();
        ensure_node(&store, "node-a").await;
        // web-0 -> node-a, web-1 -> node-b
        let mut obj = Object::new("App", "web").with_spec(&AppSpec {
            image: "web:1".into(),
            replicas: 2,
            ..Default::default()
        });
        let mut placement = BTreeMap::new();
        placement.insert("web-0".to_string(), "node-a".to_string());
        placement.insert("web-1".to_string(), "node-b".to_string());
        obj.status = serde_json::json!({ "replicas": 2, "placement": placement });
        store.create(obj).await.unwrap();

        reconcile(&store, &rt, "node-a", &mut NetManager::new()).await.unwrap();
        let running = rt.list().await;
        assert_eq!(running.len(), 1);
        assert_eq!(running[0].name, "web-0", "node-a runs only its placed replica");
    }

    #[tokio::test]
    async fn agent_heartbeats_and_reports_its_node() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let rt = MockRuntime::default();
        ensure_node(&store, "node-a").await;
        place_app(&store, "web", 2, "node-a").await;
        reconcile(&store, &rt, "node-a", &mut NetManager::new()).await.unwrap();
        let n = store.get("Node", "default", "node-a").await.unwrap();
        assert_eq!(n.status["sandbox_count"], 2);
        assert!(n.status.get("heartbeat").and_then(|v| v.as_u64()).unwrap_or(0) > 0);
    }

    #[tokio::test]
    async fn reconcile_is_idempotent() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let rt = MockRuntime::default();
        ensure_node(&store, "node-a").await;
        place_app(&store, "api", 2, "node-a").await;
        assert_eq!(reconcile(&store, &rt, "node-a", &mut NetManager::new()).await.unwrap(), 2);
        assert_eq!(reconcile(&store, &rt, "node-a", &mut NetManager::new()).await.unwrap(), 0);
    }
}
