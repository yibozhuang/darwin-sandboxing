//! fleet-agent — the node component. Its job: make the set of sandboxes actually
//! running on this node match the desired `App`s (the reconcile loop), and report
//! status back. The runtime is abstracted behind [`Runtime`] so the reconcile
//! *logic* is testable without root/dsbx; the real backend (`KegRuntime`, wrapping
//! keg::instance + dsbx) is the next increment. In P1 the agent runs in-process
//! against the shared store; in P3 it becomes a remote gRPC client.

use async_trait::async_trait;
use fleet_api::kinds::AppSpec;
use fleet_api::Store;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

mod health;
pub mod hwinfo;
pub mod ingress;
mod keg_runtime;
mod logserver;
mod net;
mod netpolicy;
pub mod overlay;
mod remote;
mod sandbox_ip;
pub mod utun;
pub use keg_runtime::KegRuntime;
pub use logserver::{serve_logs, NodeTls};
pub use netpolicy::NetPolicy;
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
    /// Host paths shared read+write into the sandbox (persistent volumes).
    pub mounts: Vec<String>,
    /// Dedicated uid for network isolation (assigned when the App is on a Network).
    pub uid: Option<u32>,
    /// Allow GPU (Metal) access — from `AppSpec.resources.gpu`.
    pub gpu: bool,
    /// Hard memory cap in bytes (`setrlimit`), from `AppSpec.resources.memory`.
    pub memory: Option<u64>,
    /// CPU cap as a percent of one core (e.g. 0.5 cores -> 50), from `AppSpec.resources.cpu`.
    pub cpus: Option<u32>,
}

impl SandboxSpec {
    /// A stable fingerprint of the user-controlled spec (image, env, mounts, uid, resources),
    /// used to detect a spec change and roll the replica — not just an image change.
    ///
    /// Call it BEFORE the volatile runtime env (Service endpoints, `DSBX_BIND_IP`) is added:
    /// those change with cluster state and must never churn a sandbox (the scale model — observed
    /// state never restarts workloads). It is injected as `FLEET_SPEC_HASH` and echoed back by the
    /// runtime, so the next reconcile compares it without recomputing from the (now volatile) env.
    ///
    /// The hash uses a **fixed** algorithm (FNV-1a over a canonical encoding), NOT
    /// `DefaultHasher`: `DefaultHasher`'s algorithm is unspecified across Rust releases, so a
    /// rebuilt agent could compute a different digest for the same spec and mass-restart every
    /// running replica (each stored hash would suddenly mismatch). This digest must be identical
    /// for the same spec across every build and machine, forever.
    fn config_hash(&self) -> String {
        use std::fmt::Write as _;
        let mut env: Vec<&String> = self.env.iter().collect();
        env.sort(); // a mere reordering in the manifest must not force a needless restart
        let mut mounts: Vec<&String> = self.mounts.iter().collect();
        mounts.sort();
        // Field-tagged + newline-delimited so two different specs can't collide by
        // concatenating to the same bytes (e.g. an env value that looks like a mount path).
        let mut canon = String::new();
        let _ = writeln!(canon, "image\t{}", self.image);
        for e in env {
            let _ = writeln!(canon, "env\t{e}");
        }
        for m in mounts {
            let _ = writeln!(canon, "mount\t{m}");
        }
        let _ = writeln!(canon, "uid\t{:?}", self.uid);
        let _ = writeln!(canon, "gpu\t{}", self.gpu);
        let _ = writeln!(canon, "memory\t{:?}", self.memory);
        let _ = writeln!(canon, "cpus\t{:?}", self.cpus);
        format!("{:016x}", fnv1a64(canon.as_bytes()))
    }
}

/// FNV-1a (64-bit): a small, fixed, well-known hash. Used instead of `DefaultHasher` because
/// its result must be byte-for-byte stable across agent builds (see [`SandboxSpec::config_hash`]).
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// A sandbox the runtime currently has on this node.
#[derive(Debug, Clone, PartialEq)]
pub struct Running {
    pub name: String,
    pub app: String,
    pub image: String,
    pub ready: bool,
    /// The per-sandbox overlay IP this sandbox is actually bound to (its `DSBX_BIND_IP`), if
    /// any. Lets the agent recover IP assignments after a restart instead of renumbering
    /// already-running sandboxes.
    pub ip: Option<String>,
    /// The `FLEET_SPEC_HASH` the sandbox was created with (see [`SandboxSpec::config_hash`]),
    /// echoed back by the runtime so reconcile can roll the replica on ANY spec change, not
    /// just an image change. `None` for sandboxes created before hashing (they fall back to
    /// the image comparison, so an upgrade doesn't mass-restart them).
    pub spec_hash: Option<String>,
}

/// What a node runtime must do. `KegRuntime` implements this over keg::instance;
/// `MockRuntime` (tests) implements it in memory.
#[async_trait]
pub trait Runtime: Send + Sync {
    async fn list(&self) -> Vec<Running>;
    async fn start(&self, spec: &SandboxSpec) -> anyhow::Result<()>;
    async fn stop(&self, name: &str) -> anyhow::Result<()>;

    /// Garbage-collect: remove every sandbox this runtime manages that is NOT in `keep`
    /// — moved/removed replicas AND stale *dead* records left by crashes or deleted Apps.
    /// Default = stop the live ones (`list` is liveness-filtered); `KegRuntime` also
    /// clears dead records so they don't accumulate.
    async fn prune(&self, keep: &BTreeSet<String>) -> anyhow::Result<()> {
        for r in self.list().await {
            if !keep.contains(&r.name) {
                let _ = self.stop(&r.name).await;
            }
        }
        Ok(())
    }
}

/// The host directory backing one replica's named volume. Rooted at
/// `$FLEET_VOLUME_ROOT` (default `$HOME/.fleet/volumes`); stable across restarts +
/// reschedules to the same node, so a stateful replica keeps its data.
fn volume_dir(app: &str, replica: &str, name: &str) -> std::path::PathBuf {
    let root = std::env::var("FLEET_VOLUME_ROOT").unwrap_or_else(|_| {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        format!("{home}/.fleet/volumes")
    });
    std::path::PathBuf::from(root)
        .join(format!("{app}-{replica}"))
        .join(name)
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
#[allow(clippy::too_many_arguments)]
pub async fn reconcile(
    store: &Arc<dyn Store>,
    rt: &dyn Runtime,
    node: &str,
    ip: &mut SandboxIp,
    pol: &mut NetPolicy,
    hp: &mut health::Health,
) -> anyhow::Result<usize> {
    let apps = store.list("App", None).await?;
    let running = rt.list().await;
    let mut actions = 0;

    // Replicas the scheduler assigned to this node -> how to run them.
    let mut desired: BTreeMap<String, SandboxSpec> = BTreeMap::new();
    let mut desired_hash: BTreeMap<String, String> = BTreeMap::new();
    let mut app_probes: BTreeMap<String, fleet_api::kinds::Probe> = BTreeMap::new();
    let mut app_max_unavail: BTreeMap<String, u32> = BTreeMap::new();
    for app in &apps.items {
        let spec: AppSpec = serde_json::from_value(app.spec.clone()).unwrap_or_default();
        if let Some(h) = &spec.health {
            app_probes.insert(app.metadata.name.clone(), h.clone());
        }
        if let Some(mu) = spec.max_unavailable {
            app_max_unavail.insert(app.metadata.name.clone(), mu);
        }
        for (replica, home) in placement(app) {
            if home != node {
                continue;
            }
            let mut sb = SandboxSpec {
                name: replica.clone(),
                app: app.metadata.name.clone(),
                namespace: app.metadata.namespace.clone(),
                image: spec.image.clone(),
                env: spec.env.clone(),
                mounts: Vec::new(),
                uid: None,
                gpu: spec.resources.gpu,
                memory: spec.resources.memory,
                // AppSpec.resources.cpu is in cores; RunOpts.cpus is percent of one core.
                cpus: spec.resources.cpu.map(|c| (c * 100.0).round() as u32),
            };
            // Give each replica its identity: FLEET_REPLICA=<app>-<i>, FLEET_APP=<app>.
            sb.env.push(format!("FLEET_REPLICA={replica}"));
            sb.env.push(format!("FLEET_APP={}", app.metadata.name));
            // Persistent volumes: a stable per-replica host dir, shared read+write, with
            // its path exposed via env (survives restart + reschedule-to-same-node).
            for vol in &spec.volumes {
                let dir = volume_dir(&sb.app, &replica, &vol.name);
                if std::fs::create_dir_all(&dir).is_ok() {
                    let path = dir.to_string_lossy().into_owned();
                    sb.mounts.push(path.clone());
                    let key = vol.name.to_uppercase().replace('-', "_");
                    sb.env.push(format!("FLEET_VOLUME_{key}={path}"));
                    if let Some(ev) = &vol.env {
                        sb.env.push(format!("{ev}={path}"));
                    }
                }
            }
            // Fingerprint the user-facing spec now, before the volatile runtime env (Service
            // endpoints, DSBX_BIND_IP) is added below, and carry it as FLEET_SPEC_HASH so
            // reconcile rolls the replica on ANY spec change, not just an image change.
            let hash = sb.config_hash();
            sb.env.push(format!("FLEET_SPEC_HASH={hash}"));
            desired_hash.insert(replica.clone(), hash);
            desired.insert(replica.clone(), sb);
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
    let subnet = store.get("Node", "default", node).await.ok().and_then(|n| {
        n.status
            .get("subnet")
            .and_then(|v| v.as_str())
            .map(String::from)
    });
    if let Some(cidr) = &subnet {
        ip.set_subnet(cidr);
    }
    // Re-adopt the IPs of sandboxes that are already running (e.g. survived an agent restart:
    // dsbx double-forks, so they outlive us). The allocator is in-memory and starts empty on
    // restart; without this it would renumber them to fresh octets, diverging from the IP they
    // are actually bound to — breaking their host alias and the Service endpoint we report.
    for r in &running {
        if let Some(addr) = &r.ip {
            ip.seed(&r.name, addr);
        }
    }
    ip.reconcile(&desired.keys().cloned().collect());
    ip.apply();
    // Pin each sandbox to its per-sandbox IP ONLY when that IP is actually aliased —
    // which requires root (`ip.apply()` no-ops otherwise). Without root there is no
    // per-sandbox networking, so we leave DSBX_BIND_IP unset and the app binds the shared
    // host loopback (like a keg sandbox) — reachable at 127.0.0.1, so single-node dev and
    // the examples work with no sudo. (Trade-off: without root, co-located replicas of the
    // same port would collide; the per-sandbox-IP layer that prevents that needs root.)
    if keg::network::is_root() {
        for (name, spec) in desired.iter_mut() {
            if let Some(addr) = ip.ip(name) {
                spec.env.push(format!("DSBX_BIND_IP={addr}"));
            }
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
            let s: fleet_api::kinds::NetworkPolicySpec =
                serde_json::from_value(p.spec.clone()).ok()?;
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
    // Start missing replicas CONCURRENTLY, and isolate failures: one slow/failing start
    // (e.g. an image whose registry is briefly down and whose pull retries) must not
    // serialize ahead of — or abort — the others. So a local-image replica (like the
    // registry itself) comes up immediately instead of waiting behind other replicas'
    // retrying pulls. Failures are logged; the next reconcile retries them.
    let starts = desired
        .iter()
        .filter(|(name, _)| !have.contains(name.as_str()))
        .map(|(name, spec)| async move { (name.as_str(), rt.start(spec).await) });
    for (name, res) in futures::future::join_all(starts).await {
        match res {
            Ok(()) => {
                // Fresh sandbox -> forget any stale failure count so it gets the full startup grace
                // (else a replica that crash-looped past the threshold can never recover; see
                // Health::reset).
                hp.reset(name);
                actions += 1;
            }
            Err(e) => tracing::warn!(replica = %name, "start failed (will retry): {e:#}"),
        }
    }
    // GC: remove anything managed here that isn't assigned here anymore (moved / removed
    // App) plus stale dead records — see Runtime::prune.
    let keep: BTreeSet<String> = desired.keys().cloned().collect();
    let removed = running
        .iter()
        .filter(|r| !desired.contains_key(&r.name))
        .count();
    let _ = rt.prune(&keep).await;
    actions += removed;

    // Rolling update: recreate replicas whose image is outdated (stop now -> started
    // fresh next reconcile), keeping at most `max_unavailable` (default 1) of an App's
    // replicas down at once. Health-gated — a replica counts as available only when
    // running AND ready, so a bad image can't take every replica down.
    let running_names: HashSet<&str> = running.iter().map(|r| r.name.as_str()).collect();
    // A replica is outdated when its image OR any other spec field changed. The image is
    // compared directly; everything else via the config-hash the runtime echoes back. A
    // sandbox created before hashing reports no hash — it falls back to the image check, so
    // upgrading the agent doesn't mass-restart already-running replicas.
    let needs_recreate = |r: &Running| match desired.get(&r.name) {
        None => false,
        Some(d) => {
            d.image != r.image
                || r.spec_hash
                    .as_ref()
                    .is_some_and(|h| desired_hash.get(&r.name) != Some(h))
        }
    };
    let outdated_apps: BTreeSet<String> = running
        .iter()
        .filter(|r| needs_recreate(r))
        .map(|r| r.app.clone())
        .collect();
    for app in &outdated_apps {
        let budget = app_max_unavail.get(app).copied().unwrap_or(1).max(1) as usize;
        let app_desired: Vec<&String> = desired
            .keys()
            .filter(|n| n.rsplit_once('-').map(|(a, _)| a) == Some(app.as_str()))
            .collect();
        let available = app_desired
            .iter()
            .filter(|n| running_names.contains(n.as_str()) && hp.is_ready(n))
            .count();
        let mut unavailable = app_desired.len().saturating_sub(available);
        for r in &running {
            if &r.app != app || unavailable >= budget {
                continue;
            }
            if needs_recreate(r) {
                rt.stop(&r.name).await?;
                unavailable += 1;
                actions += 1;
            }
        }
    }

    // Health: probe each running replica that declares a check (against its own IP),
    // mark readiness (gates its Service endpoint, reported via the heartbeat), and
    // restart replicas that fail repeatedly (self-heal). No-probe replicas are ready.
    let live_now: BTreeSet<String> = rt.list().await.iter().map(|r| r.name.clone()).collect();
    hp.retain(&live_now);
    let mut probes = Vec::new();
    for name in &live_now {
        let app = name.rsplit_once('-').map(|(a, _)| a).unwrap_or("");
        match app_probes.get(app) {
            Some(p) => {
                // Probe the replica where it actually listens: its per-sandbox overlay IP
                // when we have one (root), else the shared host loopback (same place the
                // app binds without root — see the DSBX_BIND_IP note above).
                let addr = if keg::network::is_root() {
                    ip.ip(name).cloned()
                } else {
                    Some("127.0.0.1".to_string())
                };
                if let Some(addr) = addr {
                    let (n, pr) = (name.clone(), p.clone());
                    probes.push(async move {
                        (
                            n,
                            health::probe(&addr, &pr, std::time::Duration::from_millis(800)).await,
                        )
                    });
                }
            }
            None => hp.record(name, true), // no probe -> ready
        }
    }
    for (name, ok) in futures::future::join_all(probes).await {
        hp.record(&name, ok);
        let app = name.rsplit_once('-').map(|(a, _)| a).unwrap_or("");
        let threshold = app_probes
            .get(app)
            .and_then(|p| p.failure_threshold)
            .unwrap_or(health::DEFAULT_THRESHOLD);
        if !hp.is_ready(&name) && hp.failing(&name, threshold) {
            tracing::warn!(replica = %name, "health check failing; restarting");
            let _ = rt.stop(&name).await; // reconcile restarts it next pass
            actions += 1;
        }
    }

    Ok(actions)
}

/// How the run loop reports this node's liveness each tick: node name, sandbox count,
/// and the sandbox -> overlay-IP map (for building service endpoints). A remote agent
/// POSTs `/heartbeat`; an in-process agent records to the CP's in-memory liveness.
pub type Heartbeat = Arc<dyn Fn(String, u64, BTreeMap<String, String>, Vec<String>) + Send + Sync>;

/// Aborts a background task when dropped — used to tie the heartbeat task's lifetime to
/// the agent's `run` future (dropped on normal exit or on abort).
struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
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
pub async fn run(
    store: Arc<dyn Store>,
    rt: Arc<dyn Runtime>,
    node: String,
    resync: std::time::Duration,
    heartbeat: Heartbeat,
) {
    use futures::StreamExt;

    // The heartbeat runs in its OWN task, fully independent of the reconcile. The
    // heartbeat is what keeps the node "ready"; the reconcile can be slow (image pulls
    // retrying against a briefly-down registry, many replicas) and MUST NOT be able to
    // starve it — a stalled reconcile that stops heartbeating makes the scheduler evict
    // this node's work, cascading a transient hiccup into an outage. The reconcile
    // publishes its latest sandbox→IP + ready snapshot; the heartbeat task reports it.
    let snapshot = Arc::new(std::sync::Mutex::new((
        BTreeMap::<String, String>::new(),
        Vec::<String>::new(),
    )));
    // Bind the heartbeat task to this run: `_hb` aborts it when `run` returns OR is
    // aborted (its future drops, dropping this guard). Without this, an aborted agent —
    // e.g. a "killed" node in the scale test, which are in-process tasks — would leave a
    // detached heartbeat task reporting the node alive forever, so death detection breaks.
    // (A real node is a separate process; killing it stops everything regardless.)
    let _hb = {
        let (rt, hb, node, snap) = (
            rt.clone(),
            heartbeat.clone(),
            node.clone(),
            snapshot.clone(),
        );
        let hb_period = resync.min(std::time::Duration::from_secs(5));
        AbortOnDrop(tokio::spawn(async move {
            let mut tick = tokio::time::interval(hb_period);
            loop {
                tick.tick().await;
                let count = rt.list().await.len() as u64;
                let (ips, ready) = snap.lock().unwrap().clone();
                let (hb, n) = (hb.clone(), node.clone());
                tokio::task::spawn_blocking(move || hb(n, count, ips, ready));
            }
        }))
    };

    let mut watch = store.watch("App");
    let mut tick = tokio::time::interval(resync);
    let mut ip = SandboxIp::new();
    let mut pol = NetPolicy::new();
    let mut hp = health::Health::default();
    // Shutdown signals: restore networking (pf/accounts/aliases) on a clean exit.
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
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
        match reconcile(&store, rt.as_ref(), &node, &mut ip, &mut pol, &mut hp).await {
            Ok(n) if n > 0 => tracing::info!(node = %node, actions = n, "reconciled"),
            Ok(_) => {}
            Err(e) => tracing::warn!("reconcile error: {e:#}"),
        }
        // Publish the latest snapshot for the heartbeat task.
        *snapshot.lock().unwrap() = (ip.assignments(), hp.ready_list());
    }
    tracing::info!(node = %node, "restoring node networking");
    ip.teardown();
    pol.teardown();
}

/// In-memory runtime for tests: tracks a set of "running" sandboxes.
#[derive(Default)]
pub struct MockRuntime {
    running: std::sync::Mutex<Vec<Running>>,
    started: std::sync::Mutex<Vec<SandboxSpec>>,
}

#[async_trait]
impl Runtime for MockRuntime {
    async fn list(&self) -> Vec<Running> {
        self.running.lock().unwrap().clone()
    }
    async fn start(&self, spec: &SandboxSpec) -> anyhow::Result<()> {
        self.started.lock().unwrap().push(spec.clone());
        let ip = spec
            .env
            .iter()
            .find_map(|e| e.strip_prefix("DSBX_BIND_IP=").map(String::from));
        let spec_hash = spec
            .env
            .iter()
            .find_map(|e| e.strip_prefix("FLEET_SPEC_HASH=").map(String::from));
        self.running.lock().unwrap().push(Running {
            name: spec.name.clone(),
            app: spec.app.clone(),
            image: spec.image.clone(),
            ready: true,
            ip,
            spec_hash,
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

    #[tokio::test]
    async fn provisions_persistent_volumes() {
        let tmp = std::env::temp_dir().join(format!("fleet-vol-{}", std::process::id()));
        std::env::set_var("FLEET_VOLUME_ROOT", &tmp);
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        ensure_node(&store, "node-a").await;
        let mut obj = Object::new("App", "db").with_spec(&AppSpec {
            image: "db:1".into(),
            replicas: 1,
            volumes: vec![fleet_api::kinds::VolumeMount {
                name: "data".into(),
                env: Some("PGDATA".into()),
            }],
            ..Default::default()
        });
        obj.status = serde_json::json!({ "replicas": 1, "placement": { "db-0": "node-a" } });
        store.create(obj).await.unwrap();

        let rt = MockRuntime::default();
        reconcile(
            &store,
            &rt,
            "node-a",
            &mut SandboxIp::new(),
            &mut NetPolicy::new(),
            &mut health::Health::default(),
        )
        .await
        .unwrap();

        // a stable host dir was created + shared + exposed via env
        let dir = tmp.join("db-db-0").join("data");
        assert!(dir.exists(), "volume dir provisioned: {dir:?}");
        let started = rt.started.lock().unwrap();
        let spec = started.iter().find(|s| s.name == "db-0").unwrap();
        assert!(
            spec.mounts.iter().any(|m| m.ends_with("db-db-0/data")),
            "mount: {:?}",
            spec.mounts
        );
        assert!(
            spec.env.iter().any(|e| e.starts_with("PGDATA=")),
            "PGDATA set: {:?}",
            spec.env
        );
        assert!(
            spec.env.iter().any(|e| e.starts_with("FLEET_VOLUME_DATA=")),
            "FLEET_VOLUME_DATA set"
        );

        std::fs::remove_dir_all(&tmp).ok();
        std::env::remove_var("FLEET_VOLUME_ROOT");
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
        reconcile(
            &store,
            &rt,
            "node-a",
            &mut SandboxIp::new(),
            &mut NetPolicy::new(),
            &mut health::Health::default(),
        )
        .await
        .unwrap();
        assert_eq!(rt.list().await.len(), 2);

        place_app(&store, "web", 3, "node-a").await;
        reconcile(
            &store,
            &rt,
            "node-a",
            &mut SandboxIp::new(),
            &mut NetPolicy::new(),
            &mut health::Health::default(),
        )
        .await
        .unwrap();
        assert_eq!(rt.list().await.len(), 3);

        place_app(&store, "web", 1, "node-a").await;
        reconcile(
            &store,
            &rt,
            "node-a",
            &mut SandboxIp::new(),
            &mut NetPolicy::new(),
            &mut health::Health::default(),
        )
        .await
        .unwrap();
        assert_eq!(rt.list().await.len(), 1);

        store.delete("App", "default", "web").await.unwrap();
        reconcile(
            &store,
            &rt,
            "node-a",
            &mut SandboxIp::new(),
            &mut NetPolicy::new(),
            &mut health::Health::default(),
        )
        .await
        .unwrap();
        assert_eq!(rt.list().await.len(), 0);
    }

    /// Place an App on `node` with an explicit image (for update tests).
    async fn place_app_img(
        store: &Arc<dyn Store>,
        name: &str,
        replicas: u32,
        node: &str,
        image: &str,
    ) {
        place_app_img_mu(store, name, replicas, node, image, None).await
    }

    async fn place_app_img_mu(
        store: &Arc<dyn Store>,
        name: &str,
        replicas: u32,
        node: &str,
        image: &str,
        max_unavailable: Option<u32>,
    ) {
        let placement: BTreeMap<String, String> = (0..replicas)
            .map(|i| (format!("{name}-{i}"), node.to_string()))
            .collect();
        let mut obj = Object::new("App", name).with_spec(&AppSpec {
            image: image.into(),
            replicas,
            max_unavailable,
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
    async fn max_unavailable_rolls_multiple_replicas_at_once() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let rt = MockRuntime::default();
        ensure_node(&store, "node-a").await;
        place_app_img_mu(&store, "web", 4, "node-a", "web:1", Some(2)).await;

        let mut ip = SandboxIp::new();
        let mut hp = health::Health::default();
        reconcile(
            &store,
            &rt,
            "node-a",
            &mut ip,
            &mut NetPolicy::new(),
            &mut hp,
        )
        .await
        .unwrap();
        assert_eq!(rt.list().await.len(), 4);

        // update image with max_unavailable=2 -> two replicas roll down together
        place_app_img_mu(&store, "web", 4, "node-a", "web:2", Some(2)).await;
        reconcile(
            &store,
            &rt,
            "node-a",
            &mut ip,
            &mut NetPolicy::new(),
            &mut hp,
        )
        .await
        .unwrap();
        assert_eq!(
            rt.list().await.len(),
            2,
            "2 of 4 down at once (max_unavailable=2)"
        );
    }

    #[tokio::test]
    async fn image_change_rolls_replicas_one_at_a_time() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let rt = MockRuntime::default();
        ensure_node(&store, "node-a").await;
        place_app_img(&store, "web", 3, "node-a", "web:1").await;

        let mut ip = SandboxIp::new();
        // one persistent Health tracker (readiness must survive across passes so the
        // health-gated roll can advance) — as run() keeps it across reconciles.
        let mut hp = health::Health::default();
        reconcile(
            &store,
            &rt,
            "node-a",
            &mut ip,
            &mut NetPolicy::new(),
            &mut hp,
        )
        .await
        .unwrap();
        assert_eq!(
            rt.list()
                .await
                .iter()
                .filter(|r| r.image == "web:1")
                .count(),
            3
        );

        // update the image -> replicas roll one per reconcile (health-gated), never all-down
        place_app_img(&store, "web", 3, "node-a", "web:2").await;
        for _ in 0..8 {
            reconcile(
                &store,
                &rt,
                "node-a",
                &mut ip,
                &mut NetPolicy::new(),
                &mut hp,
            )
            .await
            .unwrap();
            assert!(
                rt.list().await.len() >= 2,
                "at least 2 replicas stay up during the roll"
            );
        }
        let imgs: Vec<String> = rt.list().await.into_iter().map(|r| r.image).collect();
        assert_eq!(imgs.len(), 3);
        assert!(
            imgs.iter().all(|i| i == "web:2"),
            "all replicas updated to web:2"
        );
    }

    /// Place a single-replica App on `node` with an explicit image + env (for spec-change tests).
    async fn place_app_env(
        store: &Arc<dyn Store>,
        name: &str,
        node: &str,
        image: &str,
        env: Vec<String>,
    ) {
        let placement: BTreeMap<String, String> = [(format!("{name}-0"), node.to_string())]
            .into_iter()
            .collect();
        let mut obj = Object::new("App", name).with_spec(&AppSpec {
            image: image.into(),
            replicas: 1,
            env,
            ..Default::default()
        });
        obj.status = serde_json::json!({ "replicas": 1, "placement": placement });
        if let Ok(mut cur) = store.get("App", "default", name).await {
            cur.spec = obj.spec;
            cur.status = obj.status;
            store.update(cur).await.unwrap();
        } else {
            store.create(obj).await.unwrap();
        }
    }

    /// A non-image spec change (here: env) must ALSO roll the replica — reconcile compares a
    /// config-hash, not just the image. Regression test for env changes being silently ignored
    /// on already-running replicas.
    #[tokio::test]
    async fn env_change_rolls_the_replica() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let rt = MockRuntime::default();
        ensure_node(&store, "node-a").await;
        place_app_env(&store, "web", "node-a", "web:1", vec!["FOO=1".into()]).await;

        let mut ip = SandboxIp::new();
        let mut hp = health::Health::default();
        reconcile(
            &store,
            &rt,
            "node-a",
            &mut ip,
            &mut NetPolicy::new(),
            &mut hp,
        )
        .await
        .unwrap();
        assert_eq!(rt.list().await.len(), 1);
        let starts_before = rt.started.lock().unwrap().len();

        // Change ONLY the env, keeping the same image.
        place_app_env(&store, "web", "node-a", "web:1", vec!["FOO=2".into()]).await;
        // Converges over a couple of reconciles: stop the outdated replica one tick, recreate
        // it (with the new env) the next.
        for _ in 0..4 {
            reconcile(
                &store,
                &rt,
                "node-a",
                &mut ip,
                &mut NetPolicy::new(),
                &mut hp,
            )
            .await
            .unwrap();
        }
        assert_eq!(rt.list().await.len(), 1, "replica back up after the roll");
        let started = rt.started.lock().unwrap();
        assert!(
            started.len() > starts_before,
            "replica was recreated for the new spec"
        );
        assert!(
            started.last().unwrap().env.iter().any(|e| e == "FOO=2"),
            "recreated with the new env: {:?}",
            started.last().unwrap().env
        );
    }

    /// A resources change (here: GPU + memory) must both **roll** the replica and actually
    /// **reach** the sandbox — resources are part of the spec fingerprint, and they now flow
    /// into the runtime (previously `RunOpts` ignored them, so a resources change did nothing).
    /// Set a single-replica App on `node` with the given image + resources.
    async fn place_app_res(
        store: &Arc<dyn Store>,
        name: &str,
        node: &str,
        image: &str,
        resources: fleet_api::kinds::Resources,
    ) {
        let placement: BTreeMap<String, String> = [(format!("{name}-0"), node.to_string())]
            .into_iter()
            .collect();
        let mut obj = Object::new("App", name).with_spec(&AppSpec {
            image: image.into(),
            replicas: 1,
            resources,
            ..Default::default()
        });
        obj.status = serde_json::json!({ "replicas": 1, "placement": placement });
        if let Ok(mut cur) = store.get("App", "default", name).await {
            cur.spec = obj.spec;
            cur.status = obj.status;
            store.update(cur).await.unwrap();
        } else {
            store.create(obj).await.unwrap();
        }
    }

    /// The config-hash MUST be byte-for-byte identical across agent builds — otherwise an
    /// upgrade recomputes every replica's fingerprint, mismatches the stored `FLEET_SPEC_HASH`,
    /// and rolls the entire fleet for no reason. This pins the digest of a fixed spec: a change
    /// here means the encoding or algorithm moved, which would restart every running workload on
    /// rollout. Update the golden value ONLY as a deliberate, documented migration.
    #[test]
    fn config_hash_is_pinned_and_stable_across_builds() {
        let sb = SandboxSpec {
            name: "web-0".into(),
            app: "web".into(),
            namespace: "default".into(),
            image: "web:1".into(),
            env: vec!["B=2".into(), "A=1".into()],
            mounts: vec!["/data".into()],
            uid: Some(501),
            gpu: true,
            memory: Some(1073741824),
            cpus: Some(150),
        };
        assert_eq!(
            sb.config_hash(),
            "23ea2075f93ce34b",
            "the spec fingerprint changed — on upgrade this would mass-restart every running \
             replica; only change this golden value as a deliberate migration"
        );
        // Identity fields (name/app/namespace) are not part of the fingerprint, so two
        // replicas of the same spec fingerprint identically.
        let mut other = sb.clone();
        other.name = "web-9".into();
        other.namespace = "prod".into();
        assert_eq!(other.config_hash(), sb.config_hash());
    }

    /// A resources change (here: GPU + memory + cpu) must both **roll** the replica and
    /// actually **reach** the sandbox — resources are part of the spec fingerprint, and they
    /// now flow into the runtime (previously `RunOpts` ignored them, so a resources change
    /// silently did nothing).
    #[tokio::test]
    async fn resources_change_rolls_the_replica_and_reaches_the_runtime() {
        use fleet_api::kinds::Resources;
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let rt = MockRuntime::default();
        ensure_node(&store, "node-a").await;
        let mut ip = SandboxIp::new();
        let mut hp = health::Health::default();

        place_app_res(&store, "web", "node-a", "web:1", Resources::default()).await;
        reconcile(
            &store,
            &rt,
            "node-a",
            &mut ip,
            &mut NetPolicy::new(),
            &mut hp,
        )
        .await
        .unwrap();
        assert_eq!(rt.list().await.len(), 1);
        let before = rt.started.lock().unwrap().len();
        assert!(
            !rt.started.lock().unwrap().last().unwrap().gpu,
            "first sandbox ran with no GPU"
        );

        // Ask for a GPU + memory cap + CPU, same image.
        place_app_res(
            &store,
            "web",
            "node-a",
            "web:1",
            Resources {
                gpu: true,
                memory: Some(2 << 30),
                cpu: Some(1.5),
            },
        )
        .await;
        for _ in 0..4 {
            reconcile(
                &store,
                &rt,
                "node-a",
                &mut ip,
                &mut NetPolicy::new(),
                &mut hp,
            )
            .await
            .unwrap();
        }
        assert_eq!(rt.list().await.len(), 1, "replica back up after the roll");
        let started = rt.started.lock().unwrap();
        assert!(
            started.len() > before,
            "the resources change rolled the replica"
        );
        let last = started.last().unwrap();
        assert!(last.gpu, "the recreated sandbox got the GPU");
        assert_eq!(last.memory, Some(2 << 30), "and the memory cap");
        assert_eq!(last.cpus, Some(150), "cores -> percent-of-one-core");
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

        reconcile(
            &store,
            &rt,
            "node-a",
            &mut SandboxIp::new(),
            &mut NetPolicy::new(),
            &mut health::Health::default(),
        )
        .await
        .unwrap();
        let running = rt.list().await;
        assert_eq!(running.len(), 1);
        assert_eq!(
            running[0].name, "web-0",
            "node-a runs only its placed replica"
        );
    }

    #[tokio::test]
    async fn reconcile_does_not_write_the_node_status() {
        // Heartbeats moved off the durable store: reconcile runs the placed
        // sandboxes but must NOT touch the Node object (that's per-tick churn the
        // run loop now reports out-of-band via the Heartbeat callback).
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let rt = MockRuntime::default();
        ensure_node(&store, "node-a").await;
        let before = store
            .get("Node", "default", "node-a")
            .await
            .unwrap()
            .metadata
            .resource_version;
        place_app(&store, "web", 2, "node-a").await;
        reconcile(
            &store,
            &rt,
            "node-a",
            &mut SandboxIp::new(),
            &mut NetPolicy::new(),
            &mut health::Health::default(),
        )
        .await
        .unwrap();
        assert_eq!(rt.list().await.len(), 2, "placed replicas ran");
        let after = store
            .get("Node", "default", "node-a")
            .await
            .unwrap()
            .metadata
            .resource_version;
        assert_eq!(before, after, "reconcile left the Node object untouched");
    }

    #[tokio::test]
    async fn reconcile_is_idempotent() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let rt = MockRuntime::default();
        ensure_node(&store, "node-a").await;
        place_app(&store, "api", 2, "node-a").await;
        assert_eq!(
            reconcile(
                &store,
                &rt,
                "node-a",
                &mut SandboxIp::new(),
                &mut NetPolicy::new(),
                &mut health::Health::default()
            )
            .await
            .unwrap(),
            2
        );
        assert_eq!(
            reconcile(
                &store,
                &rt,
                "node-a",
                &mut SandboxIp::new(),
                &mut NetPolicy::new(),
                &mut health::Health::default()
            )
            .await
            .unwrap(),
            0
        );
    }
}
