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

pub mod ingress;
mod keg_runtime;
mod logserver;
mod net;
mod netpolicy;
mod remote;
mod sandbox_ip;
pub mod overlay;
pub mod utun;
pub use netpolicy::NetPolicy;
pub use keg_runtime::KegRuntime;
pub use logserver::serve_logs;
// net still provides the *.fleet scoped-resolver install; its pf-isolation code
// (NetManager) is retained (re-exported) for the future NetworkPolicy layer.
pub use net::{install_resolver, remove_resolver, Assignment, NetManager, NetRef};
pub use remote::{register_node, RemoteStore};
pub use sandbox_ip::SandboxIp;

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
    pub image: String,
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
    ip: &mut SandboxIp,
    pol: &mut NetPolicy,
) -> anyhow::Result<usize> {
    let apps = store.list("App", None).await?;
    let running = rt.list().await;
    let mut actions = 0;

    // Replicas the scheduler assigned to this node -> how to run them.
    let mut desired: BTreeMap<String, SandboxSpec> = BTreeMap::new();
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
        }
    }

    // Service discovery: inject every service's endpoints as env, so a sandbox can
    // reach peers by name (<SVC>_ENDPOINTS, plus <SVC>_SERVICE_HOST/PORT for the
    // first). Static at start time; live/DNS-based discovery is a later add.
    let mut disco: Vec<String> = Vec::new();
    for svc in &store.list("Service", None).await?.items {
        let key = svc.metadata.name.to_uppercase().replace('-', "_");
        let eps: Vec<String> = svc
            .status
            .get("endpoints")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|e| e.get("address").and_then(|x| x.as_str()).map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        if eps.is_empty() {
            continue;
        }
        disco.push(format!("{key}_ENDPOINTS={}", eps.join(",")));
        if let Some((host, port)) = eps[0].rsplit_once(':') {
            disco.push(format!("{key}_SERVICE_HOST={host}"));
            disco.push(format!("{key}_SERVICE_PORT={port}"));
        }
    }
    for spec in desired.values_mut() {
        spec.env.extend(disco.iter().cloned());
    }

    // Give each sandbox its own IP from the node's subnet + tell dsbx to bind it
    // (via the interposer), so co-located replicas don't collide on standard ports.
    let subnet = store
        .get("Node", "default", node)
        .await
        .ok()
        .and_then(|n| n.status.get("subnet").and_then(|v| v.as_str()).map(String::from));
    if let Some(cidr) = &subnet {
        ip.set_subnet(cidr);
    }
    ip.reconcile(&desired.keys().cloned().collect());
    ip.apply();
    for (name, spec) in desired.iter_mut() {
        if let Some(addr) = ip.ip(name) {
            spec.env.push(format!("DSBX_BIND_IP={addr}"));
        }
    }

    // Network policy: compile declared NetworkPolicies into pf rules between overlay
    // IPs and apply them (root; no-op otherwise). App->IPs come from Service endpoints.
    let policies: Vec<(String, Vec<String>)> = store
        .list("NetworkPolicy", None)
        .await?
        .items
        .iter()
        .filter_map(|p| {
            let s: fleet_api::kinds::NetworkPolicySpec = serde_json::from_value(p.spec.clone()).ok()?;
            Some((s.target, s.allow_from))
        })
        .collect();
    if !policies.is_empty() {
        let mut app_ips: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for svc in &store.list("Service", None).await?.items {
            let sp: fleet_api::kinds::ServiceSpec =
                serde_json::from_value(svc.spec.clone()).unwrap_or_default();
            let ips: Vec<String> = svc
                .status
                .get("endpoints")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|e| e.get("address").and_then(|x| x.as_str()))
                        .filter_map(|a| a.split(':').next().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            if !ips.is_empty() {
                app_ips.insert(sp.app, ips);
            }
        }
        pol.apply(&policies, &app_ips);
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

    // Rolling update: if a running replica's image no longer matches the App's spec,
    // recreate it (stop now -> started fresh next reconcile). At most one outdated
    // replica per App per pass, so an update rolls rather than dropping everything.
    let mut rolled: HashSet<String> = HashSet::new();
    for r in &running {
        if let Some(spec) = desired.get(&r.name) {
            if r.image != spec.image && !rolled.contains(&r.app) {
                rt.stop(&r.name).await?;
                rolled.insert(r.app.clone());
                actions += 1;
            }
        }
    }

    // NB: heartbeats no longer touch the durable store — the run loop reports this
    // node's liveness out-of-band (see `Heartbeat`), so at scale (§14) 5K nodes'
    // per-tick heartbeats never become 5K Raft/disk writes.
    Ok(actions)
}

/// How the run loop reports this node's liveness each tick: node name, sandbox count,
/// and the sandbox -> overlay-IP map (for building service endpoints). A remote agent
/// POSTs `/heartbeat`; an in-process agent records to the CP's in-memory liveness.
pub type Heartbeat = Arc<dyn Fn(String, u64, BTreeMap<String, String>) + Send + Sync>;

/// Seconds since the Unix epoch.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Run the reconcile loop: react to App changes immediately, and resync on a tick
/// (belt-and-suspenders against missed events / crashes).
pub async fn run(
    store: Arc<dyn Store>,
    rt: Arc<dyn Runtime>,
    node: String,
    resync: std::time::Duration,
    heartbeat: Heartbeat,
) {
    use futures::StreamExt;
    let mut watch = store.watch("App");
    let mut tick = tokio::time::interval(resync);
    let mut ip = SandboxIp::new();
    let mut pol = NetPolicy::new();
    // Shutdown signals: restore networking (pf/accounts/aliases) on a clean exit.
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    tracing::info!(node = %node, "agent reconcile loop started");
    loop {
        let term = async {
            match sigterm.as_mut() {
                Some(s) => {
                    s.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = tick.tick() => {}
            ev = watch.next() => {
                if ev.is_none() { tracing::warn!("App watch closed; stopping reconcile loop"); break; }
            }
            _ = tokio::signal::ctrl_c() => { tracing::info!("SIGINT; shutting down agent"); break; }
            _ = term => { tracing::info!("SIGTERM; shutting down agent"); break; }
        }
        match reconcile(&store, rt.as_ref(), &node, &mut ip, &mut pol).await {
            Ok(n) if n > 0 => tracing::info!(node = %node, actions = n, "reconciled"),
            Ok(_) => {}
            Err(e) => tracing::warn!("reconcile error: {e:#}"),
        }
        // Report liveness out-of-band (off the durable store) + the sandbox->IP map.
        // Offloaded so a slow heartbeat POST never stalls the reconcile loop.
        let count = rt.list().await.len() as u64;
        let ips = ip.assignments();
        let (hb, n) = (heartbeat.clone(), node.clone());
        tokio::task::spawn_blocking(move || hb(n, count, ips));
    }
    tracing::info!(node = %node, "restoring node networking");
    ip.teardown();
    pol.teardown();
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
            image: spec.image.clone(),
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
        reconcile(&store, &rt, "node-a", &mut SandboxIp::new(), &mut NetPolicy::new()).await.unwrap();
        assert_eq!(rt.list().await.len(), 2);

        place_app(&store, "web", 3, "node-a").await;
        reconcile(&store, &rt, "node-a", &mut SandboxIp::new(), &mut NetPolicy::new()).await.unwrap();
        assert_eq!(rt.list().await.len(), 3);

        place_app(&store, "web", 1, "node-a").await;
        reconcile(&store, &rt, "node-a", &mut SandboxIp::new(), &mut NetPolicy::new()).await.unwrap();
        assert_eq!(rt.list().await.len(), 1);

        store.delete("App", "default", "web").await.unwrap();
        reconcile(&store, &rt, "node-a", &mut SandboxIp::new(), &mut NetPolicy::new()).await.unwrap();
        assert_eq!(rt.list().await.len(), 0);
    }

    /// Place an App on `node` with an explicit image (for update tests).
    async fn place_app_img(store: &Arc<dyn Store>, name: &str, replicas: u32, node: &str, image: &str) {
        let placement: BTreeMap<String, String> = (0..replicas)
            .map(|i| (format!("{name}-{i}"), node.to_string()))
            .collect();
        let mut obj = Object::new("App", name).with_spec(&AppSpec {
            image: image.into(),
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
    async fn image_change_rolls_replicas_one_at_a_time() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let rt = MockRuntime::default();
        ensure_node(&store, "node-a").await;
        place_app_img(&store, "web", 3, "node-a", "web:1").await;

        let mut ip = SandboxIp::new();
        reconcile(&store, &rt, "node-a", &mut ip, &mut NetPolicy::new()).await.unwrap();
        assert_eq!(rt.list().await.iter().filter(|r| r.image == "web:1").count(), 3);

        // update the image -> replicas roll one per reconcile, never all-down
        place_app_img(&store, "web", 3, "node-a", "web:2").await;
        for _ in 0..6 {
            reconcile(&store, &rt, "node-a", &mut ip, &mut NetPolicy::new()).await.unwrap();
            assert!(rt.list().await.len() >= 2, "at least 2 replicas stay up during the roll");
        }
        let imgs: Vec<String> = rt.list().await.into_iter().map(|r| r.image).collect();
        assert_eq!(imgs.len(), 3);
        assert!(imgs.iter().all(|i| i == "web:2"), "all replicas updated to web:2");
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

        reconcile(&store, &rt, "node-a", &mut SandboxIp::new(), &mut NetPolicy::new()).await.unwrap();
        let running = rt.list().await;
        assert_eq!(running.len(), 1);
        assert_eq!(running[0].name, "web-0", "node-a runs only its placed replica");
    }

    #[tokio::test]
    async fn reconcile_does_not_write_the_node_status() {
        // Heartbeats moved off the durable store (§14): reconcile runs the placed
        // sandboxes but must NOT touch the Node object (that's per-tick churn the
        // run loop now reports out-of-band via the Heartbeat callback).
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let rt = MockRuntime::default();
        ensure_node(&store, "node-a").await;
        let before = store.get("Node", "default", "node-a").await.unwrap().metadata.resource_version;
        place_app(&store, "web", 2, "node-a").await;
        reconcile(&store, &rt, "node-a", &mut SandboxIp::new(), &mut NetPolicy::new()).await.unwrap();
        assert_eq!(rt.list().await.len(), 2, "placed replicas ran");
        let after = store.get("Node", "default", "node-a").await.unwrap().metadata.resource_version;
        assert_eq!(before, after, "reconcile left the Node object untouched");
    }

    #[tokio::test]
    async fn reconcile_is_idempotent() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let rt = MockRuntime::default();
        ensure_node(&store, "node-a").await;
        place_app(&store, "api", 2, "node-a").await;
        assert_eq!(reconcile(&store, &rt, "node-a", &mut SandboxIp::new(), &mut NetPolicy::new()).await.unwrap(), 2);
        assert_eq!(reconcile(&store, &rt, "node-a", &mut SandboxIp::new(), &mut NetPolicy::new()).await.unwrap(), 0);
    }
}
