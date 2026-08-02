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
pub use net::{
    detect_primary_ipv4, install_resolver, remove_resolver, resolve_ipv4, Assignment, NetManager,
    NetRef,
};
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
    /// Host paths shared read-only (a `hostPath` mount with `readOnly: true`).
    pub mounts_ro: Vec<String>,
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
        let mut ro: Vec<&String> = self.mounts_ro.iter().collect();
        ro.sort();
        for m in ro {
            let _ = writeln!(canon, "mount-ro\t{m}");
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

/// The node's volume root: `$FLEET_VOLUME_ROOT` (default `$HOME/.fleet/volumes`).
/// Resolved ONCE by the run loop and passed into [`reconcile`] — never read inside
/// it, so an embedder or test with a partial store can't GC the real root by
/// accident.
pub fn volume_root() -> std::path::PathBuf {
    let root = std::env::var("FLEET_VOLUME_ROOT").unwrap_or_else(|_| {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        format!("{home}/.fleet/volumes")
    });
    std::path::PathBuf::from(root)
}

/// Host paths this node is willing to share into a sandbox (`--host-path-allow`,
/// repeatable; also `FLEET_HOST_PATH_ALLOW`, colon-separated). **Empty by default** —
/// a node exposes nothing until its operator says so.
///
/// This is the load-bearing control for `hostPath` mounts: the list lives on the node,
/// so what a node exposes never depends on the control plane, a manifest, or a tenant
/// being trustworthy. A request for anything not on the list is refused.
#[derive(Debug, Clone, Default)]
pub struct HostPathPolicy {
    allowed: Vec<std::path::PathBuf>,
}

impl HostPathPolicy {
    /// Build from explicit entries plus `$FLEET_HOST_PATH_ALLOW`.
    pub fn new(entries: impl IntoIterator<Item = String>) -> Self {
        let mut allowed: Vec<std::path::PathBuf> = entries
            .into_iter()
            .chain(
                std::env::var("FLEET_HOST_PATH_ALLOW")
                    .unwrap_or_default()
                    .split(':')
                    .filter(|s| !s.is_empty())
                    .map(String::from),
            )
            .map(|s| canonical_path(std::path::Path::new(&s)))
            .collect();
        allowed.sort();
        allowed.dedup();
        Self { allowed }
    }

    /// Whether `path` may be shared: it must BE, or sit under, an allowed entry.
    /// Compared canonicalized, so a symlink can't smuggle a path past the list.
    pub fn permits(&self, path: &std::path::Path) -> bool {
        // `..` is refused outright, before any comparison. `canonical_path` applies it
        // only as far as the filesystem allows: through a component that doesn't exist,
        // `canonicalize` gives up and the walk-up DISCARDS the `..` segments (a path
        // ending in `..` has no `file_name`), so `<allowed>/nope/../../../../Users`
        // silently becomes `<allowed>/nope/Users` — a different location that then
        // compares as inside the list. Rather than reason about which `..` survived,
        // refuse them all: a node path is written literally, so this costs nothing and
        // leaves no unresolved segment to reason about.
        if path
            .components()
            .any(|s| s == std::path::Component::ParentDir)
        {
            return false;
        }
        let c = canonical_path(path);
        self.allowed.iter().any(|a| c == *a || c.starts_with(a))
    }

    pub fn is_empty(&self) -> bool {
        self.allowed.is_empty()
    }
}

/// Resolve symlinks so a check and the grant that follows refer to the same file.
///
/// A path that doesn't exist YET still has to normalize the same way as one that does,
/// or the comparison silently fails: on macOS `/var` is a symlink to `/private/var`, so
/// an allow-list entry of `/var/run` becomes `/private/var/run` while a not-yet-created
/// `/var/run/x.sock` would stay literal and never match. So canonicalize the nearest
/// existing ancestor and re-append the remainder.
fn canonical_path(p: &std::path::Path) -> std::path::PathBuf {
    if let Ok(c) = std::fs::canonicalize(p) {
        return c;
    }
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = p;
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            rest.push(name.to_owned());
        }
        if let Ok(mut base) = std::fs::canonicalize(parent) {
            for n in rest.iter().rev() {
                base.push(n);
            }
            return base;
        }
        cur = parent;
    }
    p.to_path_buf()
}

/// Roots the sandbox runtime must leave readable to EVERY sandbox — a dynamically
/// linked binary can't start otherwise. Mirrors the runtime's system set; kept here
/// because the runtime ships as a binary, not a library. Erring by listing too FEW
/// is safe (we'd reject a root the runtime would actually confine); listing too many
/// is not, so this only grows deliberately.
const SYSTEM_READABLE_ROOTS: &[&str] = &["/usr", "/System", "/bin", "/sbin", "/dev"];

/// Reject a volume root the sandbox runtime leaves world-readable.
///
/// Per-replica dirs are shared into their own sandbox and denied to every other one —
/// but only because they sit outside the system roots. Point the root at, say,
/// `/usr/local/fleet` and every workload on the node could read every app's volume,
/// silently: nothing would error, isolation would just be gone. So refuse it up front
/// rather than run with a guarantee we can't keep.
pub fn check_volume_root(root: &std::path::Path) -> anyhow::Result<()> {
    let canon = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    for sys in SYSTEM_READABLE_ROOTS {
        let sys = std::path::Path::new(sys);
        if canon == sys || canon.starts_with(sys) {
            anyhow::bail!(
                "volume root {} is inside {}, which every sandbox can read — \
                 app volumes would not be isolated. Set FLEET_VOLUME_ROOT to a path \
                 outside {:?}.",
                canon.display(),
                sys.display(),
                SYSTEM_READABLE_ROOTS
            );
        }
    }
    Ok(())
}

/// A replica's on-disk dir name. **Namespaced** (`<ns>~<app>-<replica>`): `~` can't
/// appear in a resource name, so the namespace boundary is unambiguous, which stops two
/// same-named Apps in different namespaces from sharing one directory.
fn replica_dirname(ns: &str, app: &str, replica: &str) -> String {
    format!("{ns}~{app}-{replica}")
}

/// The host directory backing one replica's named volume
/// (`<root>/<ns>~<app>-<replica>/<name>`); stable across restarts + reschedules to the
/// same node, so a stateful replica keeps its data.
fn volume_dir(
    root: &std::path::Path,
    ns: &str,
    app: &str,
    replica: &str,
    name: &str,
) -> std::path::PathBuf {
    root.join(replica_dirname(ns, app, replica)).join(name)
}

/// The ownership marker the agent writes into each replica's volume dir
/// (`.fleet-volumes.json`). It is what makes GC safe (only a marked dir was
/// provisioned by fleet, so only marked dirs are reclaimed) AND it records the owner
/// (namespace + app) and the **per-volume reclaim policy**, so the NODE can honor
/// `retain` on its own — without depending on the leader-gated volume controller
/// having created a Volume object (which may lag or be absent during a failover).
const VOLUME_MARKER: &str = ".fleet-volumes.json";

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
struct VolumeMarker {
    app: String,
    namespace: String,
    /// volume name -> its reclaim state.
    #[serde(default)]
    volumes: BTreeMap<String, VolMark>,
}

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
struct VolMark {
    /// "delete" (default) | "retain".
    #[serde(default)]
    reclaim: String,
    /// Set once the agent has observed a covering Volume object for this volume. Lets
    /// the node tell "the controller deleted the object -> reclaim now" apart from "the
    /// controller never created it yet -> keep (safe)" for a retained volume, so a
    /// controller failover can never trigger loss of retained data.
    #[serde(default)]
    confirmed: bool,
}

fn read_marker(path: &std::path::Path) -> Option<VolumeMarker> {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
}

/// Write the marker, **preserving** each volume's `confirmed` flag from any existing
/// marker (provisioning rebuilds it from the spec, which doesn't carry confirmation).
/// Compare-then-write: no disk churn on the steady-state tick.
fn write_volume_marker(replica_dir: &std::path::Path, desired: &VolumeMarker) {
    let path = replica_dir.join(VOLUME_MARKER);
    let existing = read_marker(&path);
    let mut m = desired.clone();
    if let Some(ex) = &existing {
        for (name, vm) in m.volumes.iter_mut() {
            if let Some(old) = ex.volumes.get(name) {
                vm.confirmed = old.confirmed;
            }
        }
    }
    if existing.as_ref() == Some(&m) {
        return;
    }
    if let Ok(bytes) = serde_json::to_vec(&m) {
        let _ = std::fs::write(&path, bytes);
    }
}

/// Remove a path whether it's a dir or a plain file (stray files under a dead App's
/// replica dir must not pin the dir alive forever).
fn remove_path(p: &std::path::Path) -> std::io::Result<()> {
    std::fs::remove_dir_all(p).or_else(|_| std::fs::remove_file(p))
}

/// Scan the volume root ONCE, returning every fleet-provisioned (marked) replica dir
/// with its parsed marker. This is both the GC input and the local signal that gates
/// the (network) Volume list — only a `.fleet-volumes.json`-bearing dir counts, so a
/// stray file under the root never triggers volume work. Unmarked/foreign entries are
/// ignored entirely (never returned, so never touched).
fn scan_marked_dirs(root: &std::path::Path) -> Vec<(std::path::PathBuf, VolumeMarker)> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        if dir.is_dir() {
            if let Some(m) = read_marker(&dir.join(VOLUME_MARKER)) {
                out.push((dir, m));
            }
        }
    }
    out
}

/// Level-triggered volume GC over the pre-scanned marked dirs, keyed by
/// **(namespace, app, volume)** throughout (no namespace-blind name matching).
///
/// - `alive`: (namespace, app) of every live App.
/// - `covered`: (namespace, app, volume) that still has a Volume object (Bound or
///   Released) — a Released object is how `reclaim: retain` data waits for
///   `fleet delete volume`.
///
/// A marked dir whose App is gone has each volume subdir reclaimed unless the marker
/// says `retain` AND (a Volume object still covers it OR the object was never
/// confirmed). Idempotent.
fn gc_volumes(
    marked: &mut [(std::path::PathBuf, VolumeMarker)],
    alive: &BTreeSet<(String, String)>,
    covered: &BTreeSet<(String, String, String)>,
) -> usize {
    let mut reclaimed = 0;
    for (dir, marker) in marked.iter_mut() {
        reclaimed += gc_marked_dir(dir, marker, alive, covered);
    }
    reclaimed
}

/// GC one marked replica dir. Returns the number of volume subdirs reclaimed.
fn gc_marked_dir(
    dir: &std::path::Path,
    marker: &mut VolumeMarker,
    alive: &BTreeSet<(String, String)>,
    covered: &BTreeSet<(String, String, String)>,
) -> usize {
    let is_covered = |vol: &str| {
        covered.contains(&(
            marker.namespace.clone(),
            marker.app.clone(),
            vol.to_string(),
        ))
    };
    // Confirm coverage for `retain` volumes: once we've seen the Volume object, a later
    // absence means the operator deleted it (an explicit reclaim signal) rather than
    // controller lag. `delete` volumes never consult `confirmed`, so skip them.
    let mut dirty = false;
    for (vol, vm) in marker.volumes.iter_mut() {
        if vm.reclaim == "retain" && !vm.confirmed && is_covered(vol) {
            vm.confirmed = true;
            dirty = true;
        }
    }

    let mut reclaimed = 0;
    let app_alive = alive.contains(&(marker.namespace.clone(), marker.app.clone()));
    if !app_alive {
        // read_dir must succeed before we remove anything — on a transient failure we
        // leave the dir (and its marker) fully intact and retry next tick, so we never
        // strand data by deleting the marker while the data survives.
        if let Ok(subs) = std::fs::read_dir(dir) {
            let mut kept_any = false;
            for s in subs.flatten() {
                let sname = s.file_name().to_string_lossy().into_owned();
                if sname == VOLUME_MARKER {
                    continue;
                }
                let vm = marker.volumes.get(&sname);
                let retain = vm.is_some_and(|v| v.reclaim == "retain");
                let confirmed = vm.is_some_and(|v| v.confirmed);
                // Keep while a Volume object still covers this data (Bound or Released —
                // the lifecycle record says it still matters), OR — for `retain` — while
                // we've never confirmed the object existed (controller may just be
                // lagging; only a confirmed-then-absent object means an explicit delete).
                let keep = is_covered(&sname) || (retain && !confirmed);
                if keep {
                    kept_any = true;
                } else if remove_path(&s.path()).is_ok() {
                    tracing::info!(app = %marker.app, ns = %marker.namespace,
                        dir = %s.path().display(), "reclaimed volume of deleted App");
                    reclaimed += 1;
                } else {
                    kept_any = true; // couldn't remove — keep the marker for a retry
                }
            }
            if !kept_any {
                // Everything reclaimed -> drop the marker + dir. Only here, where
                // read_dir succeeded, so the marker never outlives-then-orphans data.
                let _ = std::fs::remove_file(dir.join(VOLUME_MARKER));
                let _ = std::fs::remove_dir(dir);
                return reclaimed;
            }
        }
    }
    if dirty {
        if let Ok(bytes) = serde_json::to_vec(&*marker) {
            let _ = std::fs::write(dir.join(VOLUME_MARKER), bytes);
        }
    }
    reclaimed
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
    vol_root: &std::path::Path,
    host_paths: &HostPathPolicy,
) -> anyhow::Result<usize> {
    let apps = store.list("App", None).await?;
    let running = rt.list().await;
    let mut actions = 0;

    // Replicas the scheduler assigned to this node -> how to run them.
    let mut desired: BTreeMap<String, SandboxSpec> = BTreeMap::new();
    let mut desired_hash: BTreeMap<String, String> = BTreeMap::new();
    let mut app_probes: BTreeMap<String, fleet_api::kinds::Probe> = BTreeMap::new();
    let mut app_max_unavail: BTreeMap<String, u32> = BTreeMap::new();
    // Whether any replica placed on THIS node declares a volume — the cheap local gate
    // that keeps the volume list + GC off nodes that host no stateful data.
    let mut node_declares_volumes = false;
    for app in &apps.items {
        let spec: AppSpec = serde_json::from_value(app.spec.clone()).unwrap_or_default();
        if let Some(h) = &spec.health {
            app_probes.insert(app.metadata.name.clone(), h.clone());
        }
        if let Some(mu) = spec.max_unavailable {
            app_max_unavail.insert(app.metadata.name.clone(), mu);
        }
        for (replica, home) in app.placement() {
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
                mounts_ro: Vec::new(),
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
            let mut blocked = false;
            if !spec.volumes.is_empty() {
                let replica_dir = vol_root.join(replica_dirname(&sb.namespace, &sb.app, &replica));
                let mut vmarks = BTreeMap::new();
                for vol in &spec.volumes {
                    // Defense in depth: the server rejects unsafe volume names, but never
                    // build a host path from one that slipped through (path traversal).
                    if !fleet_api::kinds::valid_volume_name(&vol.name) {
                        tracing::warn!(app = %sb.app, volume = %vol.name,
                            "skipping volume with unsafe name");
                        continue;
                    }
                    let key = vol.name.to_uppercase().replace('-', "_");
                    // A hostPath mount shares an EXISTING node path — fleet never creates,
                    // owns or reclaims it, so it gets no dir, marker or GC entry. The node's
                    // own allow-list decides; anything else refuses to start rather than
                    // running with less confinement than the manifest implies.
                    if let Some(hp) = vol.source.host_path() {
                        let path = std::path::Path::new(hp);
                        if !host_paths.permits(path) {
                            tracing::error!(app = %sb.app, replica = %replica, path = %hp,
                                "hostPath not permitted by this node's allow-list \
                                 (--host-path-allow); refusing to start the replica");
                            blocked = true;
                            break;
                        }
                        let path = canonical_path(path).to_string_lossy().into_owned();
                        if vol.source.read_only() {
                            sb.mounts_ro.push(path.clone());
                        } else {
                            sb.mounts.push(path.clone());
                        }
                        sb.env.push(format!("FLEET_VOLUME_{key}={path}"));
                        if let Some(ev) = &vol.env {
                            sb.env.push(format!("{ev}={path}"));
                        }
                        continue;
                    }
                    // Managed volume: a stable per-replica dir fleet owns and reclaims.
                    node_declares_volumes = true;
                    let dir = volume_dir(vol_root, &sb.namespace, &sb.app, &replica, &vol.name);
                    if std::fs::create_dir_all(&dir).is_ok() {
                        let path = dir.to_string_lossy().into_owned();
                        sb.mounts.push(path.clone());
                        sb.env.push(format!("FLEET_VOLUME_{key}={path}"));
                        if let Some(ev) = &vol.env {
                            sb.env.push(format!("{ev}={path}"));
                        }
                        vmarks.insert(
                            vol.name.clone(),
                            VolMark {
                                reclaim: vol.source.reclaim().unwrap_or("delete").to_string(),
                                confirmed: false,
                            },
                        );
                    }
                }
                // Mark the replica dir as fleet-provisioned (ownership + reclaim policy
                // for the GC below; an unmarked dir is never reclaimed). Only when the
                // App actually has managed data — a hostPath-only App owns nothing here.
                if !vmarks.is_empty() {
                    write_volume_marker(
                        &replica_dir,
                        &VolumeMarker {
                            app: sb.app.clone(),
                            namespace: sb.namespace.clone(),
                            volumes: vmarks,
                        },
                    );
                }
            }
            if blocked {
                continue;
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

    // Volume lifecycle GC — level-triggered: reclaim fleet-provisioned volume dirs
    // covered by neither a live App nor a Volume object (a Released volume keeps its
    // data; see gc_volumes). The volume root is scanned ONCE here; that scan is both the
    // GC input and the gate — we fetch the (network) Volume list only if a replica here
    // declares a volume OR the node actually holds a marked dir, so nodes with no
    // stateful data (and stray non-fleet files) pay zero network cost. Skipped when the
    // Volume list can't be fetched: deleting data off a degraded read would be
    // catastrophic.
    let mut marked = scan_marked_dirs(vol_root);
    if node_declares_volumes || !marked.is_empty() {
        if let Ok(vols) = store.list("Volume", None).await {
            let alive: BTreeSet<(String, String)> = apps
                .items
                .iter()
                .map(|a| (a.metadata.namespace.clone(), a.metadata.name.clone()))
                .collect();
            let covered: BTreeSet<(String, String, String)> = vols
                .items
                .iter()
                .filter_map(|v| {
                    let vs: fleet_api::kinds::VolumeSpec =
                        serde_json::from_value(v.spec.clone()).ok()?;
                    Some((v.metadata.namespace.clone(), vs.app?, vs.volume))
                })
                .collect();
            actions += gc_volumes(&mut marked, &alive, &covered);
        }
    }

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
        if hp.should_restart(&name, threshold) {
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
    host_paths: HostPathPolicy,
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
    // Delay, not the default Burst: if one reconcile blocks (a slow sandbox start can take tens of
    // seconds), don't then fire every missed tick back-to-back. A burst of reconciles bursts health
    // probes, which used to collapse a replica's startup grace to an instant and crash-loop it.
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut ip = SandboxIp::new();
    let mut pol = NetPolicy::new();
    // Give Health the reconcile cadence so its wall-clock startup grace is `period × threshold`.
    let mut hp = health::Health::new(resync);
    let vol_root = volume_root();
    // Refuse to reconcile if volume data would land somewhere every sandbox can read
    // — better a loud stop than silently running without the isolation we advertise.
    if let Err(e) = check_volume_root(&vol_root) {
        tracing::error!("refusing to start: {e:#}");
        return;
    }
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
        match reconcile(
            &store,
            rt.as_ref(),
            &node,
            &mut ip,
            &mut pol,
            &mut hp,
            &vol_root,
            &host_paths,
        )
        .await
        {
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

    /// A volume root for tests that don't exercise volumes (doesn't exist, so
    /// provisioning and GC both no-op).
    fn no_volumes() -> std::path::PathBuf {
        std::env::temp_dir().join("fleet-agent-tests-novol")
    }

    #[tokio::test]
    async fn provisions_volumes_and_reclaims_them_when_nothing_covers_the_data() {
        let tmp = std::env::temp_dir().join(format!("fleet-vol-{}", std::process::id()));
        std::fs::remove_dir_all(&tmp).ok();
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        ensure_node(&store, "node-a").await;
        let mut obj = Object::new("App", "db").with_spec(&AppSpec {
            image: "db:1".into(),
            replicas: 1,
            volumes: vec![fleet_api::kinds::VolumeMount {
                name: "data".into(),
                env: Some("PGDATA".into()),
                source: fleet_api::kinds::VolumeSource::Managed {
                    reclaim: Some("retain".into()),
                },
            }],
            ..Default::default()
        });
        obj.status = serde_json::json!({ "replicas": 1, "placement": { "db-0": "node-a" } });
        store.create(obj).await.unwrap();

        let rt = MockRuntime::default();
        let mut ip = SandboxIp::new();
        let mut hp = health::Health::default();
        reconcile(
            &store,
            &rt,
            "node-a",
            &mut ip,
            &mut NetPolicy::new(),
            &mut hp,
            &tmp,
            &HostPathPolicy::default(),
        )
        .await
        .unwrap();

        // a stable host dir was created + shared + exposed via env, and marked ours (in
        // the namespaced layout <ns>~<app>-<replica>).
        let replica_dir = tmp.join("default~db-db-0");
        let dir = replica_dir.join("data");
        assert!(dir.exists(), "volume dir provisioned: {dir:?}");
        let marker = read_marker(&replica_dir.join(VOLUME_MARKER)).unwrap();
        assert_eq!(
            (marker.app.as_str(), marker.namespace.as_str()),
            ("db", "default")
        );
        assert_eq!(
            marker.volumes.get("data").map(|v| v.reclaim.as_str()),
            Some("retain"),
            "marker records the reclaim policy so the node can enforce it alone"
        );
        {
            let started = rt.started.lock().unwrap();
            let spec = started.iter().find(|s| s.name == "db-0").unwrap();
            assert!(
                spec.mounts
                    .iter()
                    .any(|m| m.ends_with("default~db-db-0/data")),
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
        }

        // Delete the App but keep a Volume object covering (db, data) — what the
        // volume controller leaves behind for `reclaim: retain` (phase Released):
        // the node-local data must survive, and the marker gets confirmed.
        let mut vol = Object::new("Volume", "db.data").with_spec(&fleet_api::kinds::VolumeSpec {
            app: Some("db".into()),
            volume: "data".into(),
            reclaim: Some("retain".into()),
            volume_type: Some("local".into()),
        });
        vol.status = serde_json::json!({ "phase": "Released" });
        store.create(vol).await.unwrap();
        store.delete("App", "default", "db").await.unwrap();
        reconcile(
            &store,
            &rt,
            "node-a",
            &mut ip,
            &mut NetPolicy::new(),
            &mut hp,
            &tmp,
            &HostPathPolicy::default(),
        )
        .await
        .unwrap();
        assert!(dir.exists(), "a Released Volume keeps its node-local data");
        assert!(
            read_marker(&replica_dir.join(VOLUME_MARKER))
                .unwrap()
                .volumes["data"]
                .confirmed,
            "seeing the covering Volume object confirms the marker"
        );

        // Drop the Volume too (`fleet delete volume`) -> now that coverage was
        // confirmed, its absence means an explicit reclaim -> the dir is reclaimed.
        store.delete("Volume", "default", "db.data").await.unwrap();
        reconcile(
            &store,
            &rt,
            "node-a",
            &mut ip,
            &mut NetPolicy::new(),
            &mut hp,
            &tmp,
            &HostPathPolicy::default(),
        )
        .await
        .unwrap();
        assert!(
            !replica_dir.exists(),
            "confirmed retain whose Volume was deleted -> reclaimed"
        );
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// Build a marked replica dir under `root` with the given (ns, app, replica) and a
    /// set of (volume, reclaim, confirmed) entries + created subdirs.
    fn mark_dir(
        root: &std::path::Path,
        ns: &str,
        app: &str,
        replica: &str,
        vols: &[(&str, &str, bool)],
    ) -> std::path::PathBuf {
        let dir = root.join(replica_dirname(ns, app, replica));
        let mut volumes = BTreeMap::new();
        for (v, reclaim, confirmed) in vols {
            std::fs::create_dir_all(dir.join(v)).unwrap();
            volumes.insert(
                v.to_string(),
                VolMark {
                    reclaim: reclaim.to_string(),
                    confirmed: *confirmed,
                },
            );
        }
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(VOLUME_MARKER),
            serde_json::to_vec(&VolumeMarker {
                app: app.into(),
                namespace: ns.into(),
                volumes,
            })
            .unwrap(),
        )
        .unwrap();
        dir
    }

    /// gc_volumes safety + policy: unmarked/foreign dirs untouched; alive App kept;
    /// namespace-scoped coverage; per-volume delete vs retain; confirmed-but-uncovered
    /// retain reclaimed while unconfirmed retain is kept.
    #[test]
    fn gc_volumes_honors_markers_coverage_and_policy() {
        let root = std::env::temp_dir().join(format!("fleet-volgc-{}", std::process::id()));
        std::fs::remove_dir_all(&root).ok();

        // deleted app `old` in ns `prod`: `data` delete -> reclaimed; `keep` retain +
        // covered -> survives.
        let dead = mark_dir(
            &root,
            "prod",
            "old",
            "old-0",
            &[("data", "delete", true), ("keep", "retain", true)],
        );
        // alive app `web` in ns `default` -> untouched.
        let live_dir = mark_dir(
            &root,
            "default",
            "web",
            "web-0",
            &[("data", "delete", false)],
        );
        // same app NAME `web` but in ns `prod`, deleted -> must be reclaimed despite the
        // live default/web (namespace-scoped, not name-blind).
        let other_ns = mark_dir(&root, "prod", "web", "web-0", &[("data", "delete", false)]);
        // deleted app `r1`: retain but NEVER confirmed -> kept (controller-lag safe).
        let unconfirmed = mark_dir(&root, "default", "r1", "r1-0", &[("data", "retain", false)]);
        // deleted app `r2`: retain, confirmed, now uncovered -> reclaimed (explicit delete).
        let confirmed = mark_dir(&root, "default", "r2", "r2-0", &[("data", "retain", true)]);
        // a foreign/user dir (no marker, not a legacy replica dir) -> never touched.
        let user = root.join("my-notes");
        std::fs::create_dir_all(user.join("stuff")).unwrap();

        let alive = BTreeSet::from([("default".to_string(), "web".to_string())]);
        let covered = BTreeSet::from([("prod".to_string(), "old".to_string(), "keep".to_string())]);
        let n = gc_volumes(&mut scan_marked_dirs(&root), &alive, &covered);
        assert_eq!(n, 3, "old/data, prod/web/data, r2/data reclaimed");
        assert!(!dead.join("data").exists(), "delete volume reclaimed");
        assert!(dead.join("keep").exists(), "covered retain survives");
        assert!(
            dead.join(VOLUME_MARKER).exists(),
            "marker stays while data stays"
        );
        assert!(live_dir.join("data").exists(), "alive App untouched");
        assert!(
            !other_ns.exists(),
            "same-name app in another ns is reclaimed"
        );
        assert!(
            unconfirmed.join("data").exists(),
            "unconfirmed retain kept (lag-safe)"
        );
        assert!(!confirmed.exists(), "confirmed+uncovered retain reclaimed");
        assert!(user.join("stuff").exists(), "foreign dir never touched");
        assert_eq!(
            gc_volumes(&mut scan_marked_dirs(&root), &alive, &covered),
            0,
            "idempotent"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    /// A transient read_dir failure on a dead App's replica dir must NOT delete the
    /// marker and strand the data. Simulated by making the reclaim of a subdir fail:
    /// here a covered-then-kept path keeps the marker (the removal only happens when
    /// read_dir succeeds and nothing is kept).
    #[test]
    fn gc_keeps_marker_when_anything_is_kept() {
        let root = std::env::temp_dir().join(format!("fleet-volkeep-{}", std::process::id()));
        std::fs::remove_dir_all(&root).ok();
        // retain + uncovered + unconfirmed -> kept; marker must remain for the retry.
        let dir = mark_dir(&root, "default", "db", "db-0", &[("data", "retain", false)]);
        assert_eq!(
            gc_volumes(
                &mut scan_marked_dirs(&root),
                &BTreeSet::new(),
                &BTreeSet::new()
            ),
            0
        );
        assert!(dir.join("data").exists(), "kept data survives");
        assert!(
            dir.join(VOLUME_MARKER).exists(),
            "marker never removed while data is kept"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    /// Allow-list matching is by path COMPONENT, not string prefix — `/var/run` must
    /// not admit `/var/runner`. (A string-prefix check is how look-alike bypasses get in.)
    #[test]
    fn allow_list_matches_components_not_string_prefixes() {
        let p = HostPathPolicy::new(["/var/run".to_string()]);
        assert!(p.permits(std::path::Path::new("/var/run")));
        assert!(p.permits(std::path::Path::new("/var/run/app-daemon.sock")));
        assert!(!p.permits(std::path::Path::new("/var/runner/secrets")));
        assert!(!p.permits(std::path::Path::new("/var")));
        assert!(!p.permits(std::path::Path::new("/etc/passwd")));
        // Empty policy permits nothing — the default posture.
        assert!(!HostPathPolicy::default().permits(std::path::Path::new("/var/run")));
    }

    /// The allow-list gates ONLY `hostPath`. A managed volume never consults it, so
    /// stateful Apps keep working on a node that shares nothing (the default).
    #[tokio::test]
    async fn managed_volumes_ignore_the_host_path_allow_list() {
        let tmp = std::env::temp_dir().join(format!("fleet-hp-managed-{}", std::process::id()));
        std::fs::remove_dir_all(&tmp).ok();
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        ensure_node(&store, "node-a").await;
        let mut obj = Object::new("App", "db").with_spec(&AppSpec {
            image: "db:1".into(),
            replicas: 1,
            volumes: vec![fleet_api::kinds::VolumeMount {
                name: "data".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        obj.status = serde_json::json!({ "replicas": 1, "placement": { "db-0": "node-a" } });
        store.create(obj).await.unwrap();

        let rt = MockRuntime::default();
        // Empty policy — this node shares no host paths at all.
        reconcile(
            &store,
            &rt,
            "node-a",
            &mut SandboxIp::new(),
            &mut NetPolicy::new(),
            &mut health::Health::default(),
            &tmp,
            &HostPathPolicy::default(),
        )
        .await
        .unwrap();
        assert_eq!(rt.list().await.len(), 1, "managed volume App still starts");
        assert!(tmp.join("default~db-db-0").join("data").exists());
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// The allow-list is the node's own boundary, so `..` must never walk out of it —
    /// including through a component that doesn't exist, where `canonicalize` gives up
    /// and leaves the `..` segments in place for a component-wise comparison to accept.
    #[test]
    fn host_path_allow_list_refuses_parent_traversal() {
        let base = std::env::temp_dir().join(format!("fleet-hp-trav-{}", std::process::id()));
        let inside = base.join("inside");
        std::fs::create_dir_all(&inside).unwrap();
        let pol = HostPathPolicy::new([base.to_string_lossy().into_owned()]);

        assert!(pol.permits(&inside), "a path under the entry is permitted");
        assert!(pol.permits(&base), "the entry itself is permitted");
        // Every component exists, so this resolves and lands outside.
        assert!(
            !pol.permits(&base.join("inside/../../..")),
            "resolvable .. must not escape the allow-list"
        );
        // `nope` does not exist, so canonicalization stops short; the walk-up then drops
        // the `..` and the path would otherwise compare as inside the list.
        assert!(
            !pol.permits(&base.join("nope/../../../../Users")),
            ".. through a missing component must not escape the allow-list"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    /// A hostPath the node doesn't permit refuses the replica rather than starting it
    /// with less sharing than the manifest asked for.
    #[tokio::test]
    async fn host_path_requires_the_node_to_permit_it() {
        let tmp = std::env::temp_dir().join(format!("fleet-hp-deny-{}", std::process::id()));
        std::fs::remove_dir_all(&tmp).ok();
        let shared = std::env::temp_dir().join(format!("fleet-hp-shared-{}", std::process::id()));
        std::fs::create_dir_all(&shared).unwrap();

        let mk = |store: &Arc<dyn Store>| {
            let mut obj = Object::new("App", "svc").with_spec(&AppSpec {
                image: "svc:1".into(),
                replicas: 1,
                volumes: vec![fleet_api::kinds::VolumeMount {
                    name: "sock".into(),
                    source: fleet_api::kinds::VolumeSource::HostPath {
                        path: shared.to_string_lossy().into_owned(),
                        read_only: true,
                    },
                    ..Default::default()
                }],
                ..Default::default()
            });
            obj.status = serde_json::json!({ "replicas": 1, "placement": { "svc-0": "node-a" } });
            let store = store.clone();
            async move { store.create(obj).await.unwrap() }
        };

        // Not permitted -> the replica does not start.
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        ensure_node(&store, "node-a").await;
        mk(&store).await;
        let rt = MockRuntime::default();
        reconcile(
            &store,
            &rt,
            "node-a",
            &mut SandboxIp::new(),
            &mut NetPolicy::new(),
            &mut health::Health::default(),
            &tmp,
            &HostPathPolicy::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            rt.list().await.len(),
            0,
            "unpermitted hostPath must not start"
        );

        // Permitted -> starts, shared READ-ONLY, and fleet creates no dir for it.
        let rt = MockRuntime::default();
        let policy = HostPathPolicy::new([shared.to_string_lossy().into_owned()]);
        reconcile(
            &store,
            &rt,
            "node-a",
            &mut SandboxIp::new(),
            &mut NetPolicy::new(),
            &mut health::Health::default(),
            &tmp,
            &policy,
        )
        .await
        .unwrap();
        let started = rt.started.lock().unwrap();
        let spec = started.iter().find(|s| s.name == "svc-0").expect("started");
        assert!(spec.mounts_ro.iter().any(|m| m.contains("fleet-hp-shared")));
        assert!(spec.mounts.is_empty(), "readOnly must not grant write");
        assert!(
            !tmp.exists(),
            "fleet owns no directory for a hostPath mount"
        );
        drop(started);
        std::fs::remove_dir_all(&shared).ok();
    }

    /// A volume root inside a system-readable location can't be isolated, so the agent
    /// must refuse it rather than run with a guarantee it can't keep.
    #[test]
    fn rejects_a_volume_root_the_sandbox_cannot_confine() {
        for bad in ["/usr/local/fleet", "/usr", "/System/x", "/bin/vols"] {
            assert!(
                check_volume_root(std::path::Path::new(bad)).is_err(),
                "{bad} must be rejected"
            );
        }
        for ok in [
            "/Users/me/.fleet/volumes",
            "/opt/fleet",
            "/private/var/fleet",
        ] {
            assert!(
                check_volume_root(std::path::Path::new(ok)).is_ok(),
                "{ok} must be accepted"
            );
        }
    }

    /// Unmarked dirs (foreign / user files under the root) are never touched, and a
    /// stray file/dir under the root never registers as a marked dir for the GC gate.
    #[test]
    fn gc_never_touches_unmarked_dirs() {
        let root = std::env::temp_dir().join(format!("fleet-volun-{}", std::process::id()));
        std::fs::remove_dir_all(&root).ok();
        let foreign = root.join("db-db-0"); // looks like a replica dir but has NO marker
        std::fs::create_dir_all(foreign.join("data")).unwrap();
        assert!(
            scan_marked_dirs(&root).is_empty(),
            "unmarked dirs don't count toward the gate"
        );
        let n = gc_volumes(
            &mut scan_marked_dirs(&root),
            &BTreeSet::new(),
            &BTreeSet::new(),
        );
        assert_eq!(n, 0, "no marked dirs -> nothing reclaimed");
        assert!(foreign.join("data").exists(), "unmarked dir left alone");
        std::fs::remove_dir_all(&root).ok();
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
            &no_volumes(),
            &HostPathPolicy::default(),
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
            &no_volumes(),
            &HostPathPolicy::default(),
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
            &no_volumes(),
            &HostPathPolicy::default(),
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
            &no_volumes(),
            &HostPathPolicy::default(),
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
            &no_volumes(),
            &HostPathPolicy::default(),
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
            &no_volumes(),
            &HostPathPolicy::default(),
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
            &no_volumes(),
            &HostPathPolicy::default(),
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
                &no_volumes(),
                &HostPathPolicy::default(),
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
            &no_volumes(),
            &HostPathPolicy::default(),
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
                &no_volumes(),
                &HostPathPolicy::default(),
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
            mounts_ro: Vec::new(),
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
            &no_volumes(),
            &HostPathPolicy::default(),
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
                &no_volumes(),
                &HostPathPolicy::default(),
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
            &no_volumes(),
            &HostPathPolicy::default(),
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
            &no_volumes(),
            &HostPathPolicy::default(),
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
                &mut health::Health::default(),
                &no_volumes(),
                &HostPathPolicy::default(),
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
                &mut health::Health::default(),
                &no_volumes(),
                &HostPathPolicy::default(),
            )
            .await
            .unwrap(),
            0
        );
    }
}
