//! fleet-agent — the node component. Its job: make the set of sandboxes actually
//! running on this node match the desired `App`s (the reconcile loop), and report
//! status back. The runtime is abstracted behind [`Runtime`] so the reconcile
//! *logic* is testable without root/dsbx; the real backend (`KegRuntime`, wrapping
//! keg::instance + dsbx) is the next increment. In P1 the agent runs in-process
//! against the shared store; in P3 it becomes a remote gRPC client.

use async_trait::async_trait;
pub mod sekey;

use fleet_api::kinds::AppSpec;
use fleet_api::Store;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

// Public because [`reconcile`] takes a `&mut health::Health`: the probe state has to
// outlive one pass (a replica's startup grace is measured across them), so the caller owns
// it — and a caller outside this crate could not name the type otherwise.
pub mod flowattr;
pub mod health;
pub mod hwinfo;
pub mod ingress;
pub mod ipedit;
mod keg_runtime;
pub mod listenport;
mod logserver;
mod net;
pub mod netpolicy;
pub mod overlay;
pub mod pfstate;
mod remote;
mod sandbox_ip;
pub mod usage;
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
    /// Dedicated uid, derived from the sandbox's address — the identity pf enforces on.
    pub uid: Option<u32>,
    /// The group every sandbox shares (`keg::runtime::SANDBOX_GID`). Unique uid so each
    /// sandbox is a distinct thing to police; common gid so a deliberately *shared*
    /// resource — the on-host asset cache — stays writable by all of them.
    pub gid: Option<u32>,
    /// Allow GPU (Metal) access — from `AppSpec.resources.gpu`.
    pub gpu: bool,
    /// Hard memory cap in bytes (`setrlimit`), from `AppSpec.resources.memory`.
    pub memory: Option<u64>,
    /// CPU cap as a percent of one core (e.g. 0.5 cores -> 50), from `AppSpec.resources.cpu`.
    pub cpus: Option<u32>,
    /// The App's declared ports (`AppSpec.ports`), or `None` where there is nothing to
    /// enforce with (no per-sandbox address, i.e. no root).
    ///
    /// `Some` also means "deny this sandbox every other bind": dsbx binds these on the
    /// sandbox's own address before confining it and hands the sockets over, so the workload
    /// never performs a bind and cannot take a co-located neighbour's port on the
    /// neighbour's address — whether or not that port was ever declared.
    ///
    /// Each entry is `(published, listen)`: the port callers reach this replica on, and the
    /// port its socket is bound to. Equal unless the replica binds its own sockets, which
    /// earns it a private port nothing else on the node uses (see [`crate::listenport`]) and
    /// a pf redirect from the first to the second.
    pub listen_ports: Option<Vec<(u16, u16)>>,
    /// Whether the replica binds those sockets itself rather than being handed them. Only
    /// for a workload the bind interposer cannot reach, which cannot listen otherwise.
    pub listen_self: bool,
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
        format!("{:016x}", fnv1a64(self.canonical().as_bytes()))
    }

    /// The exact bytes [`config_hash`](Self::config_hash) digests.
    ///
    /// Split out so a test can assert the *format* rather than a magic number: what matters
    /// about this string is that a spec which used to produce certain bytes still produces
    /// them, since anything else recreates every running sandbox on upgrade.
    fn canonical(&self) -> String {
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
        // Changing the App's ports changes which sockets get pre-bound, so the replica has
        // to be recreated. The `managed` marker distinguishes "listens on nothing, binds
        // nothing" from "unmanaged" — different profiles, so they must not hash alike —
        // while `None` writes nothing at all, keeping the digest of every port-less App
        // exactly what it was before any of this existed.
        if let Some(ports) = &self.listen_ports {
            let _ = writeln!(canon, "listen-managed");
            // Switching how a replica gets its sockets is a different profile — one denies
            // every bind, the other permits one port — so it has to recreate the sandbox.
            // Written only when set, so a handover replica's digest is what it always was.
            if self.listen_self {
                let _ = writeln!(canon, "listen-self");
            }
            let mut listen = ports.clone();
            listen.sort_unstable();
            for (published, bind) in listen {
                // The bind port is only written when it differs, so a replica that was never
                // moved hashes exactly as it did before relocation existed — otherwise every
                // sandbox in every cluster would be recreated once on upgrade for no reason.
                if published == bind {
                    let _ = writeln!(canon, "listen\t{published}");
                } else {
                    let _ = writeln!(canon, "listen\t{published}\t{bind}");
                }
            }
        }
        canon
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

    /// Private ports from persistent runtime records, including replicas between starts.
    /// The allocator adopts these after an agent restart instead of renumbering listeners.
    async fn listen_assignments(&self) -> BTreeMap<String, listenport::Assignment> {
        BTreeMap::new()
    }

    /// What each sandbox is currently consuming, keyed by sandbox name.
    ///
    /// Defaults to empty: a runtime that cannot measure (a mock, an embedder's stub)
    /// reports nothing rather than zeros, and "nothing measured" stays distinguishable
    /// from "measured as idle" all the way to the dashboard.
    async fn usage(&self) -> BTreeMap<String, crate::usage::SandboxUsage> {
        BTreeMap::new()
    }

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

/// The node's volume root: `$FLEET_VOLUME_ROOT`, otherwise a traversable system
/// directory for root or `$HOME/.fleet/volumes` for an unprivileged agent.
/// Resolved once by the run loop; reconcile never reads environment paths.
pub fn volume_root() -> std::path::PathBuf {
    std::env::var_os("FLEET_VOLUME_ROOT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            if keg::network::is_root() {
                "/var/db/fleet/volumes".into()
            } else {
                legacy_volume_root()
            }
        })
}

fn legacy_volume_root() -> std::path::PathBuf {
    std::path::PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into()))
        .join(".fleet/volumes")
}

/// Prepare stopped data for the new path without moving files beneath a running process.
/// The desired mount always names `current`, so a legacy workload follows the normal
/// controller-authorized rollout before the next pass moves its data.
fn prepare_volume_dir(
    current: &std::path::Path,
    legacy: Option<&std::path::Path>,
    live: bool,
) -> anyhow::Result<std::path::PathBuf> {
    if let Some(old) = legacy.filter(|old| *old != current && old.exists()) {
        anyhow::ensure!(
            !current.exists(),
            "both volume locations exist: {} and {}; refusing to overwrite data",
            old.display(),
            current.display()
        );
        if live {
            return Ok(old.to_path_buf());
        }
        std::fs::create_dir_all(current.parent().unwrap())?;
        std::fs::rename(old, current)?;
        if keg::network::is_root() {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(current, std::fs::Permissions::from_mode(0o755))?;
        }
    }
    Ok(current.to_path_buf())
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
    /// "delete" (default) | "retain". A projected volume (a `Config`) records "delete":
    /// it holds nothing that isn't rebuilt on the next reconcile.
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
                // A projection is never retained: it holds nothing that isn't rebuildable.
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

/// Project a `Config` into `dir` as one file per key, and remove files whose key is gone.
///
/// Rewritten on every reconcile, which is what makes a Config update reach a running
/// workload **without restarting it** — the content is deliberately not part of the
/// replica's config hash, so nothing here rolls the sandbox.
///
/// Each file is written to a temp name and renamed into place. That is not only about
/// atomicity: `rename` REPLACES the destination path rather than following it, so a
/// symlink pre-planted at a key's name is overwritten instead of being followed to
/// whatever it points at. Writing in place would let anything that can create a file in
/// this directory redirect a projection onto an arbitrary path. Mode 0600, chowned to the
/// sandbox's uid when one is set — otherwise the sandbox runs as the agent's own uid and
/// already has access.
/// Values are BYTES, not text. A `Config` only ever holds strings, but a `Secret` may hold
/// a DER certificate, a keytab, or a raw key — and a UTF-8 hop here would reject exactly
/// those while quietly accepting PEM, so the limit would go unnoticed until someone stored
/// something binary.
/// Transfer managed data only before starting its owner. Walk without following symlinks:
/// a link in writable volume data must never let root change ownership outside that volume.
fn chown_to(dir: &std::path::Path, uid: Option<u32>) -> std::io::Result<()> {
    let Some(uid) = uid else { return Ok(()) };
    let metadata = std::fs::symlink_metadata(dir)?;
    if metadata.is_dir() {
        for entry in std::fs::read_dir(dir)? {
            chown_to(&entry?.path(), Some(uid))?;
        }
    }
    std::os::unix::fs::lchown(dir, Some(uid), None)
}

fn project_files(
    dir: &std::path::Path,
    data: &BTreeMap<String, Vec<u8>>,
    uid: Option<u32>,
) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    // The DIRECTORY has to be chowned too, not just the files in it. 0700 grants search
    // only to the owner, so a root-owned 0700 dir denies traversal to a sandbox that
    // dropped to another uid — every file inside it fails to open with EACCES no matter
    // who owns the file. Chowning the leaf keeps the mode at 0700 (still exactly one uid)
    // while making that uid the one that actually needs to read. Parent dirs are created
    // 0755 by `create_dir_all`, so they stay traversable.
    if let Some(u) = uid {
        std::os::unix::fs::chown(dir, Some(u), None)?;
    }
    for (k, v) in data {
        // Defense in depth: admission validates keys, but a key becomes a file name here
        // and a store can be written by more than one version of this code.
        if !fleet_api::kinds::valid_config_key(k) {
            tracing::warn!(key = %k, "skipping key that is not a safe file name");
            continue;
        }
        let tmp = dir.join(format!(".{k}.tmp"));
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(v)?;
            f.sync_all()?;
        }
        if let Some(u) = uid {
            // Propagated, not ignored: a silently-failed chown leaves a 0600 file the
            // workload cannot read, which is the same silent-EACCES failure as above.
            // Better to block the replica with a clear error than to start it blind.
            std::os::unix::fs::chown(&tmp, Some(u), None)?;
        }
        std::fs::rename(&tmp, dir.join(k))?;
    }
    // Drop files for keys that no longer exist, so removing a key actually removes it from
    // the workload's view rather than leaving a stale copy.
    for e in std::fs::read_dir(dir)?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !data.contains_key(&name) {
            let _ = std::fs::remove_file(e.path());
        }
    }
    Ok(())
}

/// Project a `Config`: text values, written by [`project_files`].
fn project_config(
    dir: &std::path::Path,
    data: &BTreeMap<String, String>,
    uid: Option<u32>,
) -> std::io::Result<()> {
    let bytes: BTreeMap<String, Vec<u8>> = data
        .iter()
        .map(|(k, v)| (k.clone(), v.as_bytes().to_vec()))
        .collect();
    project_files(dir, &bytes, uid)
}

/// Decrypt and project a `Secret` into `dir`, one file per key.
///
/// Identical on disk to a `Config` projection — same rewrite-in-place, same stale-key
/// sweep, same temp+rename (which is what stops a planted symlink redirecting a write).
/// What differs is that the plaintext exists only inside this function: it is decrypted
/// from the delivered envelope and written straight out, never held in the agent's state,
/// never logged, and never sent anywhere.
fn project_secret(
    dir: &std::path::Path,
    keys: &BTreeMap<String, fleet_api::envelope::Sealed>,
    key: &dyn crate::sekey::SecretsKey,
    me: &str,
    uid: Option<u32>,
) -> anyhow::Result<()> {
    use zeroize::Zeroize;
    // Bytes, never a String: a secret is as likely to be a DER certificate or a raw key as
    // it is to be text, and forcing UTF-8 here would reject those while silently accepting
    // PEM — a limit nobody would notice until it bit them.
    let mut plain: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (name, sealed) in keys {
        let entry = sealed
            .recipient(me)
            .ok_or_else(|| anyhow::anyhow!("no wrapped key for {me} on secret key {name:?}"))?;
        let eph = fleet_api::envelope::unb64_raw(&entry.eph_pub)
            .ok_or_else(|| anyhow::anyhow!("malformed ephemeral key"))?;
        // The value ends up on disk regardless (macOS has no tmpfs), but the data key and
        // the ECDH shared secret never do — so don't leave them in freed heap either.
        let mut shared = key.ecdh(&eph)?;
        let mut dek = fleet_api::envelope::unwrap_dek(entry, &shared)?;
        shared.zeroize();
        plain.insert(name.clone(), fleet_api::envelope::open(sealed, &dek)?);
        dek.zeroize();
    }
    let res = project_files(dir, &plain, uid);
    for v in plain.values_mut() {
        v.zeroize();
    }
    res?;
    Ok(())
}

/// Where a node caches the envelopes delivered to it, so a restart can re-project without
/// the control plane.
///
/// The cached file is the SEALED delivery — ciphertext plus this node's wrapped key — not
/// the plaintext. It is exactly what the control plane already sent over the wire and is
/// useless to anyone without this machine's Secure Enclave key, so caching it adds no
/// exposure beyond what `/var/lib/fleet` already holds.
/// `None` when either component could escape the cache directory.
///
/// Both are validated at admission, but this builds a HOST PATH from them and a store can
/// be written by more than one version of this code — the same reason the volume loop
/// re-checks `valid_volume_name`. `Path::join` happily accepts a component containing `/`
/// or `..`, so `ns = "../../etc"` would land outside the volume root entirely.
fn secret_cache_path(
    vol_root: &std::path::Path,
    ns: &str,
    name: &str,
) -> Option<std::path::PathBuf> {
    let safe = |s: &str| {
        !s.is_empty()
            && !s.contains('/')
            && !s.contains("..")
            && !s.starts_with('.')
            && !s.contains('~')
    };
    (safe(ns) && safe(name)).then(|| {
        vol_root
            .join(".secret-cache")
            .join(format!("{ns}~{name}.json"))
    })
}

/// Persist a delivery so the next reconcile can proceed without the control plane.
fn cache_delivery(
    vol_root: &std::path::Path,
    ns: &str,
    name: &str,
    keys: &BTreeMap<String, fleet_api::envelope::Sealed>,
) {
    use std::os::unix::fs::PermissionsExt;
    let Some(path) = secret_cache_path(vol_root, ns, name) else {
        tracing::warn!(namespace = %ns, secret = %name,
            "refusing to cache a delivery under an unsafe name");
        return;
    };
    let Some(dir) = path.parent() else { return };
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    if let Ok(bytes) = serde_json::to_vec(keys) {
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, bytes).is_ok() {
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}

/// Drop a cached delivery. Returns whether one was there.
///
/// Called when the control plane says the Secret is no longer this node's — the point at
/// which a cached copy stops being resilience and starts being a secret that outlived its
/// revocation.
fn forget_delivery(vol_root: &std::path::Path, ns: &str, name: &str) -> bool {
    secret_cache_path(vol_root, ns, name)
        .map(|p| std::fs::remove_file(p).is_ok())
        .unwrap_or(false)
}

/// Read back a cached delivery.
fn cached_delivery(
    vol_root: &std::path::Path,
    ns: &str,
    name: &str,
) -> Option<BTreeMap<String, fleet_api::envelope::Sealed>> {
    let bytes = std::fs::read(secret_cache_path(vol_root, ns, name)?).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Whether a directory holds no projected content — the difference between "the Config
/// hasn't been delivered yet" and "it was delivered once and the object has since gone".
fn dir_is_empty(dir: &std::path::Path) -> bool {
    match std::fs::read_dir(dir) {
        Ok(mut it) => it.next().is_none(),
        Err(_) => true,
    }
}

/// What the agent needs to serve `Secret` volumes: its own Enclave key, and a way to
/// fetch a delivery from the control plane. Bundled so `reconcile` takes one optional
/// argument rather than two, and so a node without a key (no Enclave, no helper) is
/// represented by a single `None` — it simply cannot run secret-bearing workloads.
pub struct SecretDelivery<'a> {
    pub key: &'a dyn crate::sekey::SecretsKey,
    pub store: &'a RemoteStore,
    /// This node's recipient id, `node:<name>`.
    pub me: String,
}

/// What one [`reconcile`] pass did, and what it learned about this node's replicas.
///
/// A struct rather than the bare action count it used to be: the pass is the only place
/// that knows which replicas are running the spec they were placed for, and the control
/// plane's rolling-update budget is decided from exactly that (see
/// `fleet_server::scheduler`). Reporting it out of here — rather than recomputing it in
/// the heartbeat task — keeps one answer, from the code that built the desired state.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Reconciled {
    /// Things changed on this node (starts, stops, reclaims) — 0 means the node already
    /// matched the desired state.
    pub actions: usize,
    /// Replicas running the **current** spec, and replicas running an **outdated** one.
    /// A replica in neither is not running: starting, stopped mid-roll, or blocked.
    pub updated: BTreeSet<String>,
    pub stale: BTreeSet<String>,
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
    secrets: Option<&SecretDelivery<'_>>,
) -> anyhow::Result<Reconciled> {
    reconcile_with_legacy(
        store, rt, node, ip, pol, hp, vol_root, host_paths, secrets, None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_with_legacy(
    store: &Arc<dyn Store>,
    rt: &dyn Runtime,
    node: &str,
    ip: &mut SandboxIp,
    pol: &mut NetPolicy,
    hp: &mut health::Health,
    vol_root: &std::path::Path,
    host_paths: &HostPathPolicy,
    secrets: Option<&SecretDelivery<'_>>,
    legacy_root: Option<&std::path::Path>,
) -> anyhow::Result<Reconciled> {
    let apps = store.list("App", None).await?;
    let running = rt.list().await;
    let mut actions = 0;

    // Replicas the scheduler assigned to this node -> how to run them.
    let mut desired: BTreeMap<String, SandboxSpec> = BTreeMap::new();
    let mut managed_mounts: BTreeMap<String, Vec<std::path::PathBuf>> = BTreeMap::new();
    let mut desired_hash: BTreeMap<String, String> = BTreeMap::new();
    let mut app_probes: BTreeMap<String, fleet_api::kinds::Probe> = BTreeMap::new();
    // Whether any replica placed on THIS node declares a volume — the cheap local gate
    // that keeps the volume list + GC off nodes that host no stateful data.
    let mut node_declares_volumes = false;

    // Parse each App spec ONCE: both the loop below and the Config gate need it, and at
    // 5000 nodes a second parse of every spec per tick is not free.
    let parsed: Vec<(&fleet_api::Object, AppSpec)> = apps
        .items
        .iter()
        .map(|app| {
            (
                app,
                serde_json::from_value(app.spec.clone()).unwrap_or_default(),
            )
        })
        .collect();

    // Configs projected by replicas placed HERE. Fetched BY NAME, never listed: a list
    // would pull every Config in the cluster to every node on every tick (the scale
    // model — an agent's cost must track what it runs, not the cluster's size), and it
    // would hand each agent data from namespaces it hosts nothing for. A node with no
    // Config volumes makes no call at all.
    let mut wanted: BTreeSet<(String, String)> = BTreeSet::new();
    for (app, spec) in &parsed {
        if !app.placement().values().any(|n| n == node) {
            continue;
        }
        for v in &spec.volumes {
            if let Some(name) = v.source.config() {
                wanted.insert((app.metadata.namespace.clone(), name.to_string()));
            }
        }
    }
    // Secrets referenced by replicas placed here, fetched by name over the delivery
    // endpoint (which is gated on placement + this node's certificate). Same targeted
    // shape as Configs: never a cluster-wide list.
    let mut secret_keys: BTreeMap<(String, String), BTreeMap<String, fleet_api::envelope::Sealed>> =
        BTreeMap::new();
    if let Some(d) = secrets {
        let mut want_secrets: BTreeSet<(String, String)> = BTreeSet::new();
        for (app, spec) in &parsed {
            if !app.placement().values().any(|n| n == node) {
                continue;
            }
            for v in &spec.volumes {
                if let Some(name) = v.source.secret() {
                    want_secrets.insert((app.metadata.namespace.clone(), name.to_string()));
                }
            }
        }
        for (ns, name) in &want_secrets {
            match d.store.deliver_secret(ns, name).await {
                Ok(keys) => {
                    // Cache the SEALED delivery so a restart while the control plane is
                    // unreachable can still serve this secret. Without it, a CP outage
                    // stops being "no new placements" and becomes "every rebooted node's
                    // secret-bearing workloads stay down".
                    cache_delivery(vol_root, ns, name, &keys);
                    secret_keys.insert((ns.clone(), name.clone()), keys);
                }
                // A 404 is the control plane ANSWERING: the Secret is gone, or this node no
                // longer runs a replica that mounts it. Either way the cache must be
                // dropped — deleting a Secret is usually a revocation, and serving a
                // cached copy forever would mean revocation silently did nothing. Only an
                // unreachable control plane justifies falling back.
                Err(fleet_api::StoreError::NotFound { .. }) => {
                    if forget_delivery(vol_root, ns, name) {
                        tracing::info!(namespace = %ns, secret = %name,
                            "Secret is no longer delivered to this node; dropped the cached copy");
                    }
                }
                Err(e) => match cached_delivery(vol_root, ns, name) {
                    Some(keys) => {
                        tracing::warn!(namespace = %ns, secret = %name, error = %e,
                            "control plane unreachable; using the cached envelope");
                        secret_keys.insert((ns.clone(), name.clone()), keys);
                    }
                    // Nothing cached either: leave the entry absent, which blocks the
                    // replica rather than starting it without credentials.
                    None => tracing::warn!(namespace = %ns, secret = %name,
                        error = %e, "secret delivery failed and nothing is cached"),
                },
            }
        }
    }

    let mut configs: BTreeMap<(String, String), BTreeMap<String, String>> = BTreeMap::new();
    for (ns, name) in &wanted {
        // A fetch that FAILS must not look like "the Config was deleted": leave it out of
        // the map either way, and let the mount fall back to content already projected.
        if let Ok(c) = store.get("Config", ns, name).await {
            let spec: fleet_api::kinds::ConfigSpec =
                serde_json::from_value(c.spec.clone()).unwrap_or_default();
            configs.insert((ns.clone(), name.clone()), spec.data);
        }
    }

    // Give each sandbox its own IP from the node's subnet, and with it a dedicated uid
    // (`sandbox_ip::uid_for`) — the interposer binds that IP, and pf enforces it.
    //
    // Resolved BEFORE the per-replica work below, not after, because the uid decides who
    // owns a replica's volume directories and projected files. Assigning it afterwards
    // would leave every one of them owned by root and unwritable by the sandbox that is
    // supposed to own them.
    let node_obj = store.get("Node", "default", node).await.ok();
    let subnet = node_obj.as_ref().and_then(|n| {
        n.status
            .get("subnet")
            .and_then(|v| v.as_str())
            .map(String::from)
    });
    // The overlay's own UDP port, taken from the endpoint it publishes for peers. Read
    // rather than assumed because it is ephemeral (`Overlay::new(.., 0)`). Sandboxes are
    // blocked from reaching it — see `netpolicy::identity_rules` for why that matters.
    // 0 until the overlay has published, which is also before it can carry anything.
    let overlay_port = node_obj
        .as_ref()
        .and_then(|n| n.status.get("overlay_endpoint").and_then(|v| v.as_str()))
        .and_then(|e| e.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()))
        .unwrap_or(0);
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
    // Every replica placed here, including any that turns out to be blocked below: an
    // address is a property of the replica being *desired* on this node, not of it having
    // started, and renumbering one because a Config was briefly missing would move its
    // Service endpoint out from under its peers.
    let placed_here: BTreeSet<String> = parsed
        .iter()
        .flat_map(|(app, _)| app.placement().into_iter())
        .filter(|(_, home)| home == node)
        .map(|(replica, _)| replica)
        .collect();
    ip.reconcile(&placed_here);

    // Private listen ports for the replicas that bind their own sockets. Empty unless an App
    // asked for it — a handover replica publishes and binds the same port, exactly as before.
    // Runtime records restore reservations across agent and workload restarts.
    //
    // Only with root, and for the same reason `listen_ports` is: without per-sandbox
    // addresses every replica shares the host loopback and there is no pf to redirect a
    // published port to a private one. Handing a replica a private port there would move it
    // off the port callers use and leave nothing to bring them back together — it would be
    // unreachable, in the setup people run without sudo to try things out.
    let held_listen = if keg::network::is_root() {
        rt.listen_assignments().await
    } else {
        BTreeMap::new()
    };
    let listen_plan = if keg::network::is_root() {
        let mut replicas: Vec<crate::listenport::Replica> = Vec::new();
        for (app, spec) in &parsed {
            let spec: &AppSpec = spec;
            for (replica, home) in app.placement() {
                if home == node {
                    replicas.push(crate::listenport::Replica {
                        name: replica,
                        published: spec.ports.clone(),
                        binds_own: spec.listen_mode == fleet_api::kinds::ListenMode::SelfBind,
                    });
                }
            }
        }
        pol.listen_ports.assign(&replicas, &held_listen)
    } else {
        listenport::Plan::default()
    };
    let listen_assign = &listen_plan.assignments;

    for (app, spec) in &parsed {
        let spec: &AppSpec = spec;
        if let Some(h) = &spec.health {
            app_probes.insert(app.metadata.name.clone(), h.clone());
        }
        for (replica, home) in app.placement() {
            if home != node {
                continue;
            }
            if listen_plan.blocked.contains(&replica) {
                tracing::error!(%replica, "no exclusive listen port available; refusing to start replica");
                continue;
            }
            // The uid this replica runs as, resolved now so the volume dirs and projected
            // files below are created owned by it. `None` without root: no per-sandbox
            // address to derive one from, and nothing to enforce.
            let sandbox_uid = if keg::network::is_root() {
                ip.ip(&replica).and_then(|a| crate::sandbox_ip::uid_for(a))
            } else {
                None
            };
            let mut sb = SandboxSpec {
                name: replica.clone(),
                app: app.metadata.name.clone(),
                namespace: app.metadata.namespace.clone(),
                image: spec.image.clone(),
                env: spec.env.clone(),
                mounts: Vec::new(),
                mounts_ro: Vec::new(),
                uid: sandbox_uid,
                gid: sandbox_uid.map(|_| keg::runtime::SANDBOX_GID),
                gpu: spec.resources.gpu,
                memory: spec.resources.memory,
                // AppSpec.resources.cpu is in cores; RunOpts.cpus is percent of one core.
                cpus: spec.resources.cpu.map(|c| (c * 100.0).round() as u32),
                // Only meaningful with an address of its own to pre-bind on: without root
                // there are no per-sandbox addresses, every replica shares the host
                // loopback, and reserving ports would just make co-located replicas of the
                // same App fight over one socket.
                // Published and bound on the same port, unless this replica binds its own
                // sockets and was given a private port for them.
                listen_ports: sandbox_uid.is_some().then(|| {
                    let a = listen_assign.get(&replica);
                    spec.ports
                        .iter()
                        .map(|p| (*p, a.map_or(*p, |a| a.listen_port(*p))))
                        .collect()
                }),
                // Tied to the same condition as `listen_ports`: a mode describes how those
                // sockets are obtained, so claiming one where none are managed would be a
                // statement about nothing.
                listen_self: sandbox_uid.is_some()
                    && spec.listen_mode == fleet_api::kinds::ListenMode::SelfBind,
            };
            // Give each replica its identity: FLEET_REPLICA=<app>-<i>, FLEET_APP=<app>.
            sb.env.push(format!("FLEET_REPLICA={replica}"));
            sb.env.push(format!("FLEET_APP={}", app.metadata.name));
            // A replica that binds for itself has to be told where. Callers still use the
            // published port — pf redirects it — so this is the only place the private port
            // appears, and it is only set for replicas that have one.
            if let Some(a) = listen_assign.get(&replica) {
                for (published, listen) in &a.moved {
                    sb.env.push(format!("FLEET_PORT_{published}={listen}"));
                }
                // `PORT` is what a great many workloads already read, but it names no
                // particular service — so it is set only when the App publishes one port and
                // there is nothing it could ambiguously refer to. Pushed after the App's own
                // env so it wins: the manifest's `PORT` is the published one, and binding
                // that is exactly what the profile refuses.
                if let [only] = spec.ports[..] {
                    if let Some(listen) = a.moved.get(&only) {
                        sb.env.push(format!("PORT={listen}"));
                    }
                }
            }
            // Persistent volumes: a stable per-replica host dir, shared read+write, with
            // its path exposed via env (survives restart + reschedule-to-same-node).
            let mut blocked = false;
            if !spec.volumes.is_empty() {
                let replica_dir = vol_root.join(replica_dirname(&sb.namespace, &sb.app, &replica));
                let old_dir = legacy_root
                    .map(|root| root.join(replica_dirname(&sb.namespace, &sb.app, &replica)));
                let live = running.iter().any(|r| r.name == replica);
                let actual_dir = prepare_volume_dir(&replica_dir, old_dir.as_deref(), live)?;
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
                    // A projected Config: files derived from an object, rebuilt on every
                    // reconcile so an update reaches a running workload without a restart.
                    // Shared READ-ONLY — the agent owns this directory's content, and a
                    // workload writing to it would only be editing a copy we overwrite.
                    if let Some(cname) = vol.source.config() {
                        let dir = actual_dir.join(&vol.name);
                        match configs.get(&(sb.namespace.clone(), cname.to_string())) {
                            Some(data) => {
                                if let Err(e) = project_config(&dir, data, sb.uid) {
                                    tracing::error!(app = %sb.app, replica = %replica,
                                        config = %cname, error = %e,
                                        "projecting Config failed; refusing to start the replica");
                                    blocked = true;
                                    break;
                                }
                            }
                            // No Config object — it hasn't been created yet, it was
                            // deleted, or the list call above failed. Never start a
                            // replica against an empty directory it didn't ask for; but
                            // never tear down a running one either, since a vanished
                            // object is not a reason to drop content already delivered.
                            None => {
                                if dir_is_empty(&dir) {
                                    tracing::error!(app = %sb.app, replica = %replica,
                                        config = %cname,
                                        "Config not found and nothing projected yet; \
                                         refusing to start the replica");
                                    blocked = true;
                                    break;
                                }
                                tracing::warn!(app = %sb.app, replica = %replica,
                                    config = %cname,
                                    "Config not found; keeping the content already projected");
                            }
                        }
                        let path = replica_dir.join(&vol.name).to_string_lossy().into_owned();
                        sb.mounts_ro.push(path.clone());
                        sb.env.push(format!("FLEET_VOLUME_{key}={path}"));
                        if let Some(ev) = &vol.env {
                            sb.env.push(format!("{ev}={path}"));
                        }
                        // Marked so the GC drops it when the App goes — without a marker
                        // the dir would never be collected at all (unmarked dirs are
                        // deliberately never touched).
                        node_declares_volumes = true;
                        vmarks.insert(
                            vol.name.clone(),
                            VolMark {
                                reclaim: "delete".to_string(),
                                confirmed: false,
                            },
                        );
                        continue;
                    }
                    // A projected Secret: same shape as a Config, but the content is
                    // decrypted HERE, from an envelope only this node can open. Refuses to
                    // start rather than running a workload with no credentials — a silent
                    // empty directory is the worst outcome for a secret.
                    if let Some(sname) = vol.source.secret() {
                        let dir = actual_dir.join(&vol.name);
                        match secret_keys.get(&(sb.namespace.clone(), sname.to_string())) {
                            Some(keys) => {
                                let d = secrets.expect("fetched only when delivery is available");
                                if let Err(e) = project_secret(&dir, keys, d.key, &d.me, sb.uid) {
                                    // Never log the error's payload path or content — only
                                    // that this replica cannot be served.
                                    tracing::error!(app = %sb.app, replica = %replica,
                                        secret = %sname, error = %e,
                                        "could not decrypt Secret; refusing to start the replica");
                                    blocked = true;
                                    break;
                                }
                            }
                            None => {
                                tracing::error!(app = %sb.app, replica = %replica,
                                    secret = %sname,
                                    "Secret not delivered to this node; refusing to start \
                                     the replica");
                                blocked = true;
                                break;
                            }
                        }
                        let path = replica_dir.join(&vol.name).to_string_lossy().into_owned();
                        sb.mounts_ro.push(path.clone());
                        sb.env.push(format!("FLEET_VOLUME_{key}={path}"));
                        if let Some(ev) = &vol.env {
                            sb.env.push(format!("{ev}={path}"));
                        }
                        node_declares_volumes = true;
                        vmarks.insert(
                            vol.name.clone(),
                            VolMark {
                                reclaim: "delete".to_string(),
                                confirmed: false,
                            },
                        );
                        continue;
                    }
                    // Managed volume: a stable per-replica dir fleet owns and reclaims.
                    node_declares_volumes = true;
                    let dir = actual_dir.join(&vol.name);
                    std::fs::create_dir_all(&dir)?;
                    // The agent creates this as root, but the sandbox runs as its own
                    // uid — so hand it over, or a stateful workload finds its own
                    // volume read-only. (A no-op when there is no dedicated uid.)
                    managed_mounts
                        .entry(replica.clone())
                        .or_default()
                        .push(replica_dir.join(&vol.name));
                    let path = replica_dir.join(&vol.name).to_string_lossy().into_owned();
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
                // Mark the replica dir as fleet-provisioned (ownership + reclaim policy
                // for the GC below; an unmarked dir is never reclaimed). Only when the
                // App actually has managed data — a hostPath-only App owns nothing here.
                if !vmarks.is_empty() {
                    write_volume_marker(
                        &actual_dir,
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
                // …and give its OUTBOUND cluster traffic the same identity. Without this a
                // connection the sandbox opens is sourced from whatever address the route
                // picks — the overlay gateway, shared by every sandbox on the node — so a
                // `NetworkPolicy` matching source IPs could neither admit the sandboxes it
                // named nor tell two co-located ones apart. Scoped to the overlay range:
                // egress to the internet must keep the node's address or it has no return
                // path (see `dsbx` bindshim).
                spec.env.push(format!(
                    "DSBX_BIND_NET={}",
                    fleet_server::subnet::OVERLAY_CIDR
                ));
            }
        }
    }

    // Every local sandbox's enforced identity: the uid it runs as and the one address it
    // may send from. Independent of whether any NetworkPolicy exists — this is what makes
    // an address a fact about a sandbox rather than a request to it, and every policy rule
    // below is only as true as this is.
    // Derived from the same addresses the sandboxes were given, so a rule can never name a
    // uid no sandbox runs as — which would either match nothing or block everything.
    let mut identities: Vec<crate::netpolicy::Identity> = desired
        .iter()
        .filter(|(_, spec)| spec.uid.is_some())
        .filter_map(|(name, spec)| {
            Some(crate::netpolicy::Identity {
                uid: spec.uid?,
                ip: ip.ip(name)?.clone(),
            })
        })
        .collect();
    // A running replica may still hold its old profile while a rollout is pending, or be
    // blocked from its next configuration. Keep enforcing its identity until it stops.
    for r in &running {
        if let Some(addr) = &r.ip {
            if let Some(uid) = sandbox_ip::uid_for(addr) {
                if !identities.iter().any(|i| i.uid == uid) {
                    identities.push(crate::netpolicy::Identity {
                        uid,
                        ip: addr.clone(),
                    });
                }
            }
        }
    }

    // Network policy: compile declared NetworkPolicies into pf rules between overlay
    // IPs and apply them (root; no-op otherwise). App->IPs come from Service endpoints.
    let policies: Vec<crate::netpolicy::Policy> = store
        .list("NetworkPolicy", None)
        .await?
        .items
        .iter()
        .filter_map(|p| {
            let s: fleet_api::kinds::NetworkPolicySpec =
                serde_json::from_value(p.spec.clone()).ok()?;
            // A bare `target:` (neither list) is the lock-down idiom — deny all inbound —
            // so it compiles to an empty inbound allow-list rather than to nothing.
            let allow_from = s.restricts_inbound().then(|| s.inbound().to_vec());
            Some(crate::netpolicy::Policy {
                target: s.target,
                allow_from,
                allow_to: s.allow_to,
            })
        })
        .collect();
    // Until a running replica is stopped, route to its ACTUAL assignment. Publishing the
    // next spec's redirects early would break a paused/canary rollout and could send one
    // replica's traffic to a neighbour that still holds the port.
    let listen_by_replica = {
        let mut m: BTreeMap<String, (String, crate::listenport::Assignment)> = BTreeMap::new();
        let live = running.iter().map(|r| r.name.clone()).collect();
        for (name, a) in listenport::effective_assignments(listen_assign, &held_listen, &live) {
            let addr = running
                .iter()
                .find(|r| r.name == name)
                .and_then(|r| r.ip.as_ref())
                .or_else(|| ip.ip(&name));
            if let Some(addr) = addr {
                m.insert(name, (addr.clone(), a));
            }
        }
        m
    };
    // Applied whenever there is anything to say — an identity to enforce OR a policy to
    // compile. Gating on policies alone would mean anti-spoofing only existed in clusters
    // that happened to declare a NetworkPolicy, which is backwards: the identity is what
    // a policy would rest on.
    if !policies.is_empty()
        || !identities.is_empty()
        || !listen_by_replica.is_empty()
        || pol.has_rules()
    {
        // Where each App actually is on the network. From `status.addresses` — the control
        // plane's view of every replica's overlay IP, injected on read from the heartbeats
        // — plus this node's own assignments.
        //
        // NOT from Service endpoints, which is the obvious shortcut and the wrong one:
        // endpoints exist only for Apps that publish `ports` and are gated on readiness, so
        // an App with no ports could be named in a policy and match nothing, and a source
        // App whose replicas went briefly unready would lose its grants mid-flight. A
        // firewall rule that lapses when a health check blinks is worse than no rule.
        //
        // The local assignments are folded in because they are both fresher than a
        // heartbeat round-trip and the only source at all for an in-process agent, whose
        // store is the control plane's own and never passes through read-time injection.
        let mut app_ips: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (app, _) in &parsed {
            let mut ips: Vec<String> = app
                .status
                .get("addresses")
                .and_then(|v| v.as_object())
                .map(|m| {
                    m.values()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            for (replica, home) in app.placement() {
                if home == node {
                    if let Some(local) = ip.ip(&replica) {
                        ips.push(local.clone());
                    }
                }
            }
            ips.sort();
            ips.dedup();
            if !ips.is_empty() {
                app_ips.insert(app.metadata.name.clone(), ips);
            }
        }
        // Ports an `Ingress` has published to the outside world, per App. A policy honours
        // these rather than making an App unreachable through its own Ingress — see
        // `netpolicy::compile`. Resolved Ingress -> Service -> (App, ports), because the
        // Ingress names the *service* and it is the service's ports the replicas listen on.
        let mut exposed: BTreeMap<String, Vec<u16>> = BTreeMap::new();
        let ingresses = store.list("Ingress", None).await?;
        if !ingresses.items.is_empty() {
            let services = store.list("Service", None).await?;
            for ing in &ingresses.items {
                let Ok(spec) =
                    serde_json::from_value::<fleet_api::kinds::IngressSpec>(ing.spec.clone())
                else {
                    continue;
                };
                let Some(svc) = services
                    .items
                    .iter()
                    .find(|s| s.metadata.name == spec.service)
                else {
                    continue;
                };
                let ss: fleet_api::kinds::ServiceSpec =
                    serde_json::from_value(svc.spec.clone()).unwrap_or_default();
                exposed.entry(ss.app).or_default().extend(ss.ports);
            }
            for ports in exposed.values_mut() {
                ports.sort_unstable();
                ports.dedup();
            }
        }
        pol.apply(
            &policies,
            &app_ips,
            &exposed,
            &identities,
            fleet_server::subnet::OVERLAY_CIDR,
            overlay_port,
            &listen_by_replica,
        )?;
        // …and then say whether any of it is quietly discarding a sandbox's traffic. A
        // `block drop` returns nothing, so without this the only symptom is a workload that
        // hangs.
        let ip_of_uid: BTreeMap<u32, String> =
            identities.iter().map(|i| (i.uid, i.ip.clone())).collect();
        pol.report_drops(&ip_of_uid);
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
        .map(|(name, spec)| {
            let mounts = managed_mounts.get(name);
            async move {
                let result = async {
                    if let Some(mounts) = mounts {
                        for path in mounts {
                            chown_to(path, spec.uid)?;
                        }
                    }
                    rt.start(spec).await
                }
                .await;
                (name.as_str(), result)
            }
        });
    // A replica we just started is running the current spec by construction — it was
    // started FROM it — so it belongs in `updated` below without waiting a whole
    // heartbeat for the next reconcile to observe it.
    let mut updated: BTreeSet<String> = BTreeSet::new();
    for (name, res) in futures::future::join_all(starts).await {
        match res {
            Ok(()) => {
                // Fresh sandbox -> forget any stale failure count so it gets the full startup grace
                // (else a replica that crash-looped past the threshold can never recover; see
                // Health::reset).
                hp.reset(name);
                updated.insert(name.to_string());
                actions += 1;
            }
            Err(e) => tracing::warn!(replica = %name, "start failed (will retry): {e:#}"),
        }
    }
    // GC: remove anything managed here that isn't assigned here anymore (moved / removed
    // App) plus stale dead records — see Runtime::prune.
    let mut keep: BTreeSet<String> = desired.keys().cloned().collect();
    keep.extend(
        running
            .iter()
            .filter(|r| listen_plan.blocked.contains(&r.name))
            .map(|r| r.name.clone()),
    );
    let removed = running.iter().filter(|r| !keep.contains(&r.name)).count();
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
    if let Some(old) = legacy_root {
        marked.extend(scan_marked_dirs(old));
    }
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

    // Rolling update. A replica is outdated when its image OR any other spec field
    // changed: the image is compared directly, everything else via the config-hash the
    // runtime echoes back. A sandbox created before hashing reports no hash — it falls
    // back to the image check, so upgrading the agent doesn't mass-restart running
    // replicas.
    let needs_recreate = |r: &Running| match desired.get(&r.name) {
        None => false,
        Some(d) => {
            d.image != r.image
                || r.spec_hash
                    .as_ref()
                    .is_some_and(|h| desired_hash.get(&r.name) != Some(h))
        }
    };
    // What this node can say about its replicas' spec version. A replica that is not
    // running is in NEITHER set — the control plane needs "there is an old one still up"
    // to be distinguishable from "it isn't up yet" (see fleet_server::liveness::Report).
    let mut stale: BTreeSet<String> = BTreeSet::new();
    for r in &running {
        if !desired.contains_key(&r.name) {
            continue;
        }
        if needs_recreate(r) {
            stale.insert(r.name.clone());
        } else {
            updated.insert(r.name.clone());
        }
    }

    // Recreate (stop now -> started fresh next reconcile) exactly the replicas the control
    // plane authorized in `status.rolling`. The budget — `max_unavailable`, `max_surge`,
    // the canary gate — is a property of the App across the whole cluster, so the
    // scheduler decides it against every node's reported state and this node executes the
    // answer. A node cannot make that call for itself: it sees only its own share of an
    // App, and each node independently spending "one unavailable" is how a 3-node App
    // takes three replicas down at once.
    for app in &apps.items {
        let authorized = app.rolling();
        if authorized.is_empty() {
            continue;
        }
        for name in &authorized {
            if stale.contains(name) {
                rt.stop(name).await?;
                stale.remove(name);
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
                                          // It is no longer running anything, current spec or otherwise.
            updated.remove(&name);
            stale.remove(&name);
            actions += 1;
        }
    }

    Ok(Reconciled {
        actions,
        updated,
        stale,
    })
}

/// What a node reports each tick.
///
/// A struct rather than positional arguments: this has grown from two fields to five, and
/// every one of them is optional-ish state that a future field would sit beside. All of
/// it is **in-memory on the control plane and never written to the store** — heartbeats
/// are the highest-churn thing in the cluster, and per-tick durable writes are exactly
/// what the scale model exists to prevent.
#[derive(Debug, Clone, Default)]
pub struct Beat {
    pub node: String,
    pub sandbox_count: u64,
    /// sandbox name -> overlay IP, so the service controller can build endpoints.
    pub sandbox_ips: BTreeMap<String, String>,
    /// Replicas passing their health check.
    pub ready: Vec<String>,
    /// What each sandbox is consuming right now. Bounded by sandboxes-per-node, the
    /// same bound `sandbox_ips` already carries.
    pub usage: BTreeMap<String, crate::usage::SandboxUsage>,
    /// Replicas running the current spec here, and replicas running an outdated one —
    /// the last [`Reconciled`]'s answer. The control plane decides the rolling-update
    /// budget from these; only a node can compute them.
    pub updated: BTreeSet<String>,
    pub stale: BTreeSet<String>,
}

/// How the run loop reports [`Beat`]. A remote agent POSTs `/heartbeat`; an in-process
/// agent records straight into the control plane's in-memory liveness.
pub type Heartbeat = Arc<dyn Fn(Beat) + Send + Sync>;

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
    // This node's secrets key + the client that fetches deliveries. `None` on a node that
    // has neither, which then simply refuses to start secret-bearing replicas.
    secrets: Option<(
        Arc<dyn crate::sekey::SecretsKey>,
        crate::remote::RemoteStore,
    )>,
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
        Reconciled::default(),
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
                // Sampled on the heartbeat's own task, not the reconcile's: measuring is
                // a per-sandbox walk of the process table, and it must never be able to
                // delay the signal that keeps this node marked ready.
                let usage = rt.usage().await;
                let (ips, ready, rolled) = snap.lock().unwrap().clone();
                let (hb, n) = (hb.clone(), node.clone());
                tokio::task::spawn_blocking(move || {
                    hb(Beat {
                        node: n,
                        sandbox_count: count,
                        sandbox_ips: ips,
                        ready,
                        usage,
                        updated: rolled.updated,
                        stale: rolled.stale,
                    })
                });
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
    let legacy_root = (keg::network::is_root() && std::env::var_os("FLEET_VOLUME_ROOT").is_none())
        .then(legacy_volume_root)
        .filter(|old| old != &vol_root);
    if legacy_root.is_some() {
        use std::os::unix::fs::PermissionsExt;
        let setup = || -> std::io::Result<()> {
            std::fs::create_dir_all(&vol_root)?;
            for dir in [vol_root.parent().unwrap(), vol_root.as_path()] {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
            }
            Ok(())
        };
        if let Err(e) = setup() {
            tracing::error!("could not prepare system volume root: {e}");
            return;
        }
    }
    // Cached envelopes are agent-only state; unlike mounted data, they can move immediately.
    if let Some(old) = &legacy_root {
        let cache = old.join(".secret-cache");
        let target = vol_root.join(".secret-cache");
        if cache.exists() && !target.exists() {
            if let Err(e) =
                std::fs::create_dir_all(&vol_root).and_then(|_| std::fs::rename(cache, target))
            {
                tracing::error!("could not migrate cached deliveries: {e}");
                return;
            }
        }
    }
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
        let delivery = secrets.as_ref().map(|(k, st)| SecretDelivery {
            key: k.as_ref(),
            store: st,
            me: format!("node:{node}"),
        });
        match reconcile_with_legacy(
            &store,
            rt.as_ref(),
            &node,
            &mut ip,
            &mut pol,
            &mut hp,
            &vol_root,
            &host_paths,
            delivery.as_ref(),
            legacy_root.as_deref(),
        )
        .await
        {
            Ok(r) => {
                if r.actions > 0 {
                    tracing::info!(node = %node, actions = r.actions, "reconciled");
                }
                // Publish the latest snapshot for the heartbeat task. Only on success:
                // a failed pass knows nothing new about which replicas are on which
                // spec, and reporting an empty answer would read as "nothing is running
                // the current spec" and stall (or restart) a roll.
                *snapshot.lock().unwrap() = (ip.assignments(), hp.ready_list(), r);
            }
            Err(e) => tracing::warn!("reconcile error: {e:#}"),
        }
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

impl MockRuntime {
    /// Every sandbox ever started here, in order — including ones since stopped. What a
    /// caller checks to tell "the replica is running" from "the replica was recreated".
    pub fn started(&self) -> Vec<SandboxSpec> {
        self.started.lock().unwrap().clone()
    }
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

    #[test]
    fn volume_migration_preserves_live_paths_and_stopped_data() {
        let root =
            std::env::temp_dir().join(format!("fleet-volume-migration-{}", std::process::id()));
        let old = root.join("legacy/replica");
        let new = root.join("system/replica");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(old.join("data"), b"persisted").unwrap();
        assert_eq!(prepare_volume_dir(&new, Some(&old), true).unwrap(), old);
        assert!(!new.exists());
        assert_eq!(prepare_volume_dir(&new, Some(&old), false).unwrap(), new);
        assert_eq!(std::fs::read(new.join("data")).unwrap(), b"persisted");
        assert!(!old.exists());
        assert_eq!(prepare_volume_dir(&new, Some(&old), false).unwrap(), new);
        std::fs::create_dir_all(&old).unwrap();
        assert!(prepare_volume_dir(&new, Some(&old), false).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn managed_volume_ownership_walk_does_not_follow_symlinks() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("fleet-volume-owner-{}", std::process::id()));
        std::fs::create_dir_all(root.join("data/nested")).unwrap();
        std::fs::write(root.join("data/nested/file"), b"data").unwrap();
        symlink(root.join("missing-target"), root.join("data/link")).unwrap();
        chown_to(&root.join("data"), Some(unsafe { libc::getuid() })).unwrap();
        assert!(root.join("data/link").is_symlink());
        assert!(!root.join("missing-target").exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn legacy_volume_paths_roll_before_their_data_moves() {
        let root = std::env::temp_dir().join(format!("fleet-volume-roll-{}", std::process::id()));
        let legacy = root.join("legacy");
        let current = root.join("current");
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        ensure_node(&store, "node-a").await;
        let mut app = Object::new("App", "web").with_spec(&AppSpec {
            image: "web:1".into(),
            replicas: 1,
            volumes: vec![fleet_api::kinds::VolumeMount {
                name: "data".into(),
                env: None,
                source: fleet_api::kinds::VolumeSource::Managed {
                    reclaim: Some("retain".into()),
                },
            }],
            ..Default::default()
        });
        app.status = serde_json::json!({"placement":{"web-0":"node-a"}});
        store.create(app).await.unwrap();
        let rt = MockRuntime::default();
        let mut ip = SandboxIp::new();
        let mut pol = NetPolicy::new();
        let mut hp = health::Health::default();
        let paths = HostPathPolicy::default();
        reconcile(
            &store, &rt, "node-a", &mut ip, &mut pol, &mut hp, &legacy, &paths, None,
        )
        .await
        .unwrap();
        let relative = "default~web-web-0/data";
        std::fs::write(legacy.join(relative).join("saved"), b"retained").unwrap();
        reconcile_with_legacy(
            &store,
            &rt,
            "node-a",
            &mut ip,
            &mut pol,
            &mut hp,
            &current,
            &paths,
            None,
            Some(&legacy),
        )
        .await
        .unwrap();
        assert_eq!(
            rt.started().len(),
            1,
            "wait for the controller's rollout authorization"
        );
        assert!(legacy.join(relative).exists());
        assert!(!current.join(relative).exists());
        let mut app = store.get("App", "default", "web").await.unwrap();
        app.status["rolling"] = serde_json::json!(["web-0"]);
        store.update(app).await.unwrap();
        reconcile_with_legacy(
            &store,
            &rt,
            "node-a",
            &mut ip,
            &mut pol,
            &mut hp,
            &current,
            &paths,
            None,
            Some(&legacy),
        )
        .await
        .unwrap();
        assert!(rt.list().await.is_empty());
        assert!(
            legacy.join(relative).exists(),
            "stopping does not discard volume data"
        );
        reconcile_with_legacy(
            &store,
            &rt,
            "node-a",
            &mut ip,
            &mut pol,
            &mut hp,
            &current,
            &paths,
            None,
            Some(&legacy),
        )
        .await
        .unwrap();
        assert_eq!(rt.started().len(), 2);
        assert_eq!(
            rt.started()[1].mounts,
            vec![current.join(relative).to_string_lossy().into_owned()]
        );
        assert_eq!(
            std::fs::read(current.join(relative).join("saved")).unwrap(),
            b"retained"
        );
        assert!(!legacy.join(relative).exists());
        std::fs::remove_dir_all(root).unwrap();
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
            None,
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
            None,
        )
        .await
        .unwrap();
        assert!(dir.exists(), "a Released Volume keeps its node-local data");
        assert!(
            matches!(
                read_marker(&replica_dir.join(VOLUME_MARKER))
                    .unwrap()
                    .volumes["data"],
                VolMark {
                    confirmed: true,
                    ..
                }
            ),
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
            None,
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
        // a foreign/user dir: no marker, so the scan never sees it -> never touched.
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
            None,
        )
        .await
        .unwrap();
        assert_eq!(rt.list().await.len(), 1, "managed volume App still starts");
        assert!(tmp.join("default~db-db-0").join("data").exists());
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// A Config reference resolves in the App's OWN namespace. There is no field for a
    /// namespace, so a tenant cannot name another tenant's Config — but the lookup is
    /// where that would actually break, so pin it there: a same-named Config in another
    /// namespace must not be projected.
    #[tokio::test]
    async fn a_config_reference_never_crosses_namespaces() {
        let tmp = std::env::temp_dir().join(format!("fleet-cfgns-{}", std::process::id()));
        std::fs::remove_dir_all(&tmp).ok();
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        ensure_node(&store, "node-a").await;

        // A juicy Config in someone else's namespace, same name.
        let mut victim = Object::new("Config", "shared").with_spec(&fleet_api::kinds::ConfigSpec {
            data: [("k".to_string(), "OTHER-TENANT-DATA".to_string())].into(),
        });
        victim.metadata.namespace = "victim".into();
        store.create(victim).await.unwrap();

        // An App in `attacker` referencing that name.
        let mut obj = Object::new("App", "web").with_spec(&AppSpec {
            image: "web:1".into(),
            replicas: 1,
            volumes: vec![fleet_api::kinds::VolumeMount {
                name: "settings".into(),
                env: None,
                source: fleet_api::kinds::VolumeSource::Config {
                    name: "shared".into(),
                },
            }],
            ..Default::default()
        });
        obj.metadata.namespace = "attacker".into();
        obj.status = serde_json::json!({ "replicas": 1, "placement": { "web-0": "node-a" } });
        store.create(obj).await.unwrap();

        reconcile(
            &store,
            &MockRuntime::default(),
            "node-a",
            &mut SandboxIp::new(),
            &mut NetPolicy::new(),
            &mut health::Health::default(),
            &tmp,
            &HostPathPolicy::default(),
            None,
        )
        .await
        .unwrap();

        let dir = tmp.join("attacker~web-web-0").join("settings");
        assert!(
            !dir.join("k").exists(),
            "a Config from another namespace was projected: {:?}",
            std::fs::read_to_string(dir.join("k")).ok()
        );
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// Projection writes into a directory the agent owns, but "owns" is an assumption
    /// worth testing: a symlink planted at a key's name must be replaced, not followed,
    /// and the stale-key sweep must not delete through one either.
    #[test]
    fn projection_never_follows_a_symlink_out_of_its_directory() {
        let base = std::env::temp_dir().join(format!("fleet-cfgsym-{}", std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        let dir = base.join("proj");
        std::fs::create_dir_all(&dir).unwrap();
        let victim = base.join("victim");
        std::fs::write(&victim, "ORIGINAL").unwrap();

        // A symlink sitting where a key's file will be written.
        std::os::unix::fs::symlink(&victim, dir.join("pwned")).unwrap();
        let data: BTreeMap<String, String> = [("pwned".to_string(), "ATTACKER".to_string())].into();
        project_config(&dir, &data, None).unwrap();
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "ORIGINAL",
            "rename must replace the symlink, never write through it"
        );

        // The stale sweep removes the link, not what it points at.
        std::os::unix::fs::symlink(&victim, dir.join("stale")).unwrap();
        project_config(&dir, &Default::default(), None).unwrap();
        assert!(victim.exists(), "the stale sweep deleted through a symlink");

        // A traversal key is refused rather than written.
        let bad: BTreeMap<String, String> = [("../escape".to_string(), "x".to_string())].into();
        project_config(&dir, &bad, None).unwrap();
        assert!(
            !base.join("escape").exists(),
            "a '..' key escaped the directory"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    /// A projection for a sandbox that drops to another uid must hand that uid the
    /// DIRECTORY, not just the files. 0700 grants search only to the owner, so a
    /// root-owned dir makes every file inside it unopenable by the workload — the chown
    /// of the file is useless without it, and the failure is an EACCES from inside the
    /// sandbox that looks nothing like a projection bug.
    #[test]
    fn a_projection_hands_the_directory_to_the_sandbox_uid() {
        let dir = std::env::temp_dir().join(format!("fleet-cfguid-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let data: BTreeMap<String, String> = [("k".to_string(), "v".to_string())].into();

        use std::os::unix::fs::MetadataExt;
        use std::os::unix::fs::PermissionsExt;
        let me = unsafe { libc::getuid() };
        // Chowning to a uid we are not is root-only, and asking for our OWN uid proves
        // nothing — `create_dir_all` already made the dir ours, so that version of this
        // test passes just as happily with the chown deleted. Only the root arm actually
        // covers the bug; unprivileged runs are limited to the mode invariant.
        let target = if me == 0 { 1 } else { me };
        project_config(&dir, &data, Some(target)).unwrap();
        let md = std::fs::metadata(&dir).unwrap();
        assert_eq!(
            md.permissions().mode() & 0o777,
            0o700,
            "the directory must stay 0700 — ownership is what grants access, not a wider mode"
        );
        if me == 0 {
            assert_eq!(
                md.uid(),
                target,
                "the directory was not chowned to the sandbox uid, so that uid cannot \
                 traverse it and every projected file is unreadable"
            );
            assert_eq!(std::fs::metadata(dir.join("k")).unwrap().uid(), target);
        }

        // The parent must remain traversable, or chowning the leaf buys nothing.
        let parent = std::fs::metadata(dir.parent().unwrap()).unwrap();
        assert!(
            parent.permissions().mode() & 0o111 != 0,
            "the parent directory is not traversable"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A projected Config holds nothing durable, so it must go when the App does — and
    /// unlike a managed volume there is no `retain` that could keep it. Checks the
    /// behaviour rather than how the marker happens to record it.
    #[tokio::test]
    async fn a_projected_config_dir_is_reclaimed_when_the_app_goes() {
        let tmp = std::env::temp_dir().join(format!("fleet-cfggc-{}", std::process::id()));
        std::fs::remove_dir_all(&tmp).ok();
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        ensure_node(&store, "node-a").await;
        store
            .create(
                Object::new("Config", "c").with_spec(&fleet_api::kinds::ConfigSpec {
                    data: [("k".to_string(), "v".to_string())].into(),
                }),
            )
            .await
            .unwrap();
        let mut obj = Object::new("App", "web").with_spec(&AppSpec {
            image: "web:1".into(),
            replicas: 1,
            volumes: vec![fleet_api::kinds::VolumeMount {
                name: "settings".into(),
                env: None,
                source: fleet_api::kinds::VolumeSource::Config { name: "c".into() },
            }],
            ..Default::default()
        });
        obj.status = serde_json::json!({ "replicas": 1, "placement": { "web-0": "node-a" } });
        store.create(obj).await.unwrap();

        let rt = MockRuntime::default();
        macro_rules! run {
            () => {
                reconcile(
                    &store,
                    &rt,
                    "node-a",
                    &mut SandboxIp::new(),
                    &mut NetPolicy::new(),
                    &mut health::Health::default(),
                    &tmp,
                    &HostPathPolicy::default(),
                    None,
                )
                .await
                .unwrap()
            };
        }
        run!();
        let dir = tmp.join("default~web-web-0").join("settings");
        assert!(
            dir.join("k").exists(),
            "projected before the App is deleted"
        );

        store.delete("App", "default", "web").await.unwrap();
        run!();
        assert!(
            !dir.exists(),
            "a projection must be reclaimed with its App — there is no retain for one"
        );
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// A node caches the SEALED envelope it was delivered, so a restart re-projects with
    /// the control plane unreachable. Without this, a CP outage stops being "no new
    /// placements" and becomes "every rebooted node's secret-bearing workloads stay down".
    ///
    /// What is cached must be the sealed form, never plaintext: it is exactly what came
    /// over the wire and is useless without this machine's Enclave key.
    #[test]
    fn a_cached_delivery_survives_a_control_plane_outage() {
        use crate::sekey::SecretsKey;
        use fleet_api::envelope;
        let Some(_) = crate::sekey::tests_helper_present() else {
            return;
        };
        let root = std::env::temp_dir().join(format!("fleet-seccache-{}", std::process::id()));
        std::fs::remove_dir_all(&root).ok();
        let node = crate::sekey::EnclaveKey::load_or_create(&root.join("n.key")).unwrap();

        let (mut sealed, dek) = envelope::seal(b"cached-value").unwrap();
        sealed.put_recipient(
            envelope::wrap_dek("node:me", &node.public_key().unwrap(), &dek).unwrap(),
        );
        let keys: BTreeMap<String, envelope::Sealed> = [("pw".to_string(), sealed)].into();

        assert!(
            cached_delivery(&root, "default", "db").is_none(),
            "nothing cached before the first delivery"
        );
        cache_delivery(&root, "default", "db", &keys);

        // What landed on disk is the SEALED envelope — the plaintext must not be there.
        let raw = std::fs::read(secret_cache_path(&root, "default", "db").unwrap()).unwrap();
        assert!(
            !String::from_utf8_lossy(&raw).contains("cached-value"),
            "the cache must hold ciphertext, never plaintext"
        );
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(secret_cache_path(&root, "default", "db").unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "the cache must be 0600, got {mode:o}");

        // A restart reads it back and still decrypts.
        let back = cached_delivery(&root, "default", "db").expect("cache round-trips");
        let dir = root.join("proj");
        project_secret(&dir, &back, &node, "node:me", None).unwrap();
        assert_eq!(std::fs::read(dir.join("pw")).unwrap(), b"cached-value");

        // Namespaces do not collide in the cache.
        assert!(cached_delivery(&root, "other", "db").is_none());

        // The path is built from store-supplied strings, so it must refuse anything that
        // could leave the cache directory — `Path::join` accepts `/` and `..` happily.
        for (ns, nm) in [
            ("../../../etc", "passwd"),
            ("a/b", "c"),
            ("default", "../../evil"),
            ("", "db"),
            ("default", ""),
            ("de~fault", "db"), // `~` is the field separator; ambiguity is its own bug
        ] {
            assert!(
                secret_cache_path(&root, ns, nm).is_none(),
                "unsafe cache path accepted: {ns:?}/{nm:?}"
            );
        }
        cache_delivery(&root, "../../../etc", "passwd", &keys);
        assert!(
            !std::path::Path::new("/private/tmp")
                .join("etc~passwd.json")
                .exists(),
            "a traversing cache write escaped"
        );

        // Revocation: when the control plane says the Secret is no longer this node's, the
        // cached copy must go. Serving it forever would mean deleting a Secret silently
        // did nothing on every node that already held it.
        assert!(cached_delivery(&root, "default", "db").is_some());
        assert!(
            forget_delivery(&root, "default", "db"),
            "there was one to drop"
        );
        assert!(
            cached_delivery(&root, "default", "db").is_none(),
            "a revoked Secret must not survive in the cache"
        );
        assert!(!forget_delivery(&root, "default", "db"), "idempotent");

        // The cache sits INSIDE the volume root, so the volume GC must not mistake it for
        // a replica's data. It carries no marker, and unmarked dirs are never touched —
        // but that is exactly the sort of invariant worth pinning where it is relied on.
        let marked = scan_marked_dirs(&root);
        assert!(
            !marked
                .iter()
                .any(|(d, _)| d.to_string_lossy().contains(".secret-cache")),
            "the volume GC must never consider the secret cache reclaimable"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    /// A secret is as likely to be a DER certificate, a keytab, or a raw key as it is to be
    /// text. Forcing UTF-8 would accept PEM and reject those — a limit nobody notices until
    /// it bites — so the projection is byte-oriented all the way down.
    #[test]
    fn a_secret_may_hold_arbitrary_bytes() {
        use crate::sekey::SecretsKey;
        use fleet_api::envelope;
        let Some(_) = crate::sekey::tests_helper_present() else {
            return;
        };
        let base = std::env::temp_dir().join(format!("fleet-secbin-{}", std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        let node = crate::sekey::EnclaveKey::load_or_create(&base.join("n.key")).unwrap();

        // Every byte value, including NUL and a lone 0xFF that is not valid UTF-8.
        let binary: Vec<u8> = (0u8..=255).collect();
        assert!(
            String::from_utf8(binary.clone()).is_err(),
            "the fixture must be non-UTF-8"
        );

        let mut keys = BTreeMap::new();
        let (mut sealed, dek) = envelope::seal(&binary).unwrap();
        sealed.put_recipient(
            envelope::wrap_dek("node:me", &node.public_key().unwrap(), &dek).unwrap(),
        );
        keys.insert("cert.der".to_string(), sealed);

        let dir = base.join("proj");
        project_secret(&dir, &keys, &node, "node:me", None).unwrap();
        assert_eq!(
            std::fs::read(dir.join("cert.der")).unwrap(),
            binary,
            "a binary secret must round-trip byte for byte"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    /// The node half of delivery: take an envelope wrapped for THIS node, decrypt it in
    /// the Enclave, and write the plaintext out — with the same on-disk properties a
    /// Config projection has (0600, temp+rename, stale-key sweep).
    #[test]
    fn a_secret_is_decrypted_and_projected_only_for_its_own_recipient() {
        use crate::sekey::SecretsKey;
        use fleet_api::envelope;
        let Some(_) = crate::sekey::tests_helper_present() else {
            return;
        };
        let base = std::env::temp_dir().join(format!("fleet-secproj-{}", std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        let node = crate::sekey::EnclaveKey::load_or_create(&base.join("n.key")).unwrap();
        let other = crate::sekey::EnclaveKey::load_or_create(&base.join("o.key")).unwrap();

        let mut keys = BTreeMap::new();
        for (k, v) in [("pw", "s3cret"), ("token", "abc123")] {
            let (mut sealed, dek) = envelope::seal(v.as_bytes()).unwrap();
            sealed.put_recipient(
                envelope::wrap_dek("node:me", &node.public_key().unwrap(), &dek).unwrap(),
            );
            keys.insert(k.to_string(), sealed);
        }

        let dir = base.join("proj");
        project_secret(&dir, &keys, &node, "node:me", None).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("pw")).unwrap(), "s3cret");
        assert_eq!(
            std::fs::read_to_string(dir.join("token")).unwrap(),
            "abc123"
        );

        // 0600: a secret must not be world-readable even inside a root-owned dir.
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("pw"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "a projected secret must be 0600, got {mode:o}");

        // Another node's key cannot decrypt it, and nothing is written on failure.
        let dir2 = base.join("proj2");
        assert!(
            project_secret(&dir2, &keys, &other, "node:me", None).is_err(),
            "a node that is not the recipient must not decrypt"
        );
        assert!(
            !dir2.join("pw").exists(),
            "nothing may be written on a failed decrypt"
        );

        // A key with no wrap for us is an error, not a silently-empty file.
        let mut orphan = BTreeMap::new();
        let (sealed, _) = envelope::seal(b"x").unwrap();
        orphan.insert("k".to_string(), sealed);
        assert!(project_secret(&base.join("p3"), &orphan, &node, "node:me", None).is_err());
        std::fs::remove_dir_all(&base).ok();
    }

    /// A Config is projected as one file per key, shared READ-ONLY, and exposed via env.
    #[tokio::test]
    async fn config_is_projected_as_files_and_shared_read_only() {
        let tmp = std::env::temp_dir().join(format!("fleet-cfg-{}", std::process::id()));
        std::fs::remove_dir_all(&tmp).ok();
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        ensure_node(&store, "node-a").await;
        store
            .create(
                Object::new("Config", "web-settings").with_spec(&fleet_api::kinds::ConfigSpec {
                    data: [
                        ("greeting".to_string(), "hello".to_string()),
                        ("port".to_string(), "8080".to_string()),
                    ]
                    .into(),
                }),
            )
            .await
            .unwrap();
        let mut obj = Object::new("App", "web").with_spec(&AppSpec {
            image: "web:1".into(),
            replicas: 1,
            volumes: vec![fleet_api::kinds::VolumeMount {
                name: "settings".into(),
                env: Some("CONF_DIR".into()),
                source: fleet_api::kinds::VolumeSource::Config {
                    name: "web-settings".into(),
                },
            }],
            ..Default::default()
        });
        obj.status = serde_json::json!({ "replicas": 1, "placement": { "web-0": "node-a" } });
        store.create(obj).await.unwrap();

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
            None,
        )
        .await
        .unwrap();

        let dir = tmp.join("default~web-web-0").join("settings");
        assert_eq!(
            std::fs::read_to_string(dir.join("greeting")).unwrap(),
            "hello"
        );
        assert_eq!(std::fs::read_to_string(dir.join("port")).unwrap(), "8080");
        let started = rt.started.lock().unwrap();
        let spec = started.iter().find(|s| s.name == "web-0").unwrap();
        assert!(
            spec.mounts_ro.iter().any(|m| m.ends_with("settings")),
            "a Config is shared read-only, not rw: {:?} / {:?}",
            spec.mounts,
            spec.mounts_ro
        );
        assert!(
            spec.mounts.iter().all(|m| !m.ends_with("settings")),
            "must not also be shared read-write"
        );
        assert!(spec.env.iter().any(|e| e.starts_with("CONF_DIR=")));
        assert!(spec
            .env
            .iter()
            .any(|e| e.starts_with("FLEET_VOLUME_SETTINGS=")));
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// The load-bearing property: updating a Config rewrites the files in place and does
    /// NOT roll the replica. Content must stay outside `config_hash` — include it and
    /// every rotation silently restarts every workload using it.
    #[tokio::test]
    async fn config_update_rewrites_files_without_restarting_the_replica() {
        let tmp = std::env::temp_dir().join(format!("fleet-cfgup-{}", std::process::id()));
        std::fs::remove_dir_all(&tmp).ok();
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        ensure_node(&store, "node-a").await;
        store
            .create(
                Object::new("Config", "c").with_spec(&fleet_api::kinds::ConfigSpec {
                    data: [
                        ("k".to_string(), "v1".to_string()),
                        ("gone".to_string(), "x".to_string()),
                    ]
                    .into(),
                }),
            )
            .await
            .unwrap();
        let mut obj = Object::new("App", "web").with_spec(&AppSpec {
            image: "web:1".into(),
            replicas: 1,
            volumes: vec![fleet_api::kinds::VolumeMount {
                name: "settings".into(),
                env: None,
                source: fleet_api::kinds::VolumeSource::Config { name: "c".into() },
            }],
            ..Default::default()
        });
        obj.status = serde_json::json!({ "replicas": 1, "placement": { "web-0": "node-a" } });
        store.create(obj).await.unwrap();

        let rt = MockRuntime::default();
        macro_rules! run {
            () => {
                reconcile(
                    &store,
                    &rt,
                    "node-a",
                    &mut SandboxIp::new(),
                    &mut NetPolicy::new(),
                    &mut health::Health::default(),
                    &tmp,
                    &HostPathPolicy::default(),
                    None,
                )
                .await
                .unwrap()
            };
        }
        run!();
        let hash_before = rt.running.lock().unwrap()[0].spec_hash.clone();
        let starts_before = rt.started.lock().unwrap().len();

        // Rotate: change a value and drop a key.
        let mut c = store.get("Config", "default", "c").await.unwrap();
        c.spec = serde_json::to_value(fleet_api::kinds::ConfigSpec {
            data: [("k".to_string(), "v2".to_string())].into(),
        })
        .unwrap();
        store.update(c).await.unwrap();
        run!();

        let dir = tmp.join("default~web-web-0").join("settings");
        assert_eq!(
            std::fs::read_to_string(dir.join("k")).unwrap(),
            "v2",
            "the update must reach the workload's file"
        );
        assert!(
            !dir.join("gone").exists(),
            "a key removed from the Config must disappear, not linger stale"
        );
        assert_eq!(
            rt.running.lock().unwrap()[0].spec_hash,
            hash_before,
            "config content must NOT change the replica's config hash"
        );
        assert_eq!(
            rt.started.lock().unwrap().len(),
            starts_before,
            "the replica must not be restarted by a Config update"
        );
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// A missing Config must not start a replica against an empty directory — but once
    /// content has been delivered, a vanished object must not tear the workload down.
    #[tokio::test]
    async fn missing_config_blocks_first_start_then_keeps_running_on_delete() {
        let tmp = std::env::temp_dir().join(format!("fleet-cfgmiss-{}", std::process::id()));
        std::fs::remove_dir_all(&tmp).ok();
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        ensure_node(&store, "node-a").await;
        let mut obj = Object::new("App", "web").with_spec(&AppSpec {
            image: "web:1".into(),
            replicas: 1,
            volumes: vec![fleet_api::kinds::VolumeMount {
                name: "settings".into(),
                env: None,
                source: fleet_api::kinds::VolumeSource::Config { name: "c".into() },
            }],
            ..Default::default()
        });
        obj.status = serde_json::json!({ "replicas": 1, "placement": { "web-0": "node-a" } });
        store.create(obj).await.unwrap();

        let rt = MockRuntime::default();
        macro_rules! run {
            () => {
                reconcile(
                    &store,
                    &rt,
                    "node-a",
                    &mut SandboxIp::new(),
                    &mut NetPolicy::new(),
                    &mut health::Health::default(),
                    &tmp,
                    &HostPathPolicy::default(),
                    None,
                )
                .await
                .unwrap()
            };
        }
        run!();
        assert!(
            rt.list().await.is_empty(),
            "no Config and nothing projected: the replica must not start"
        );

        // Create it -> the replica starts and content lands.
        store
            .create(
                Object::new("Config", "c").with_spec(&fleet_api::kinds::ConfigSpec {
                    data: [("k".to_string(), "v".to_string())].into(),
                }),
            )
            .await
            .unwrap();
        run!();
        assert!(
            rt.list().await.iter().any(|r| r.name == "web-0"),
            "starts once the Config exists"
        );

        // Delete it -> already-delivered content stays and the replica keeps running.
        store.delete("Config", "default", "c").await.unwrap();
        run!();
        assert!(
            rt.list().await.iter().any(|r| r.name == "web-0"),
            "a deleted Config must not tear down a running replica"
        );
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
            None,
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
            None,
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
            None,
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
            None,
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
            None,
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
            None,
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

    /// Stand in for the control plane's rolling-update decision: publish `status.rolling`,
    /// the replicas an agent is authorized to recreate. The budget itself
    /// (`max_unavailable` / `max_surge` / the canary gate) is computed cluster-wide by the
    /// scheduler — see `fleet_server::scheduler` and the end-to-end rollout test in the
    /// `fleet` crate. What these tests pin down is the agent's half: it recreates exactly
    /// what it was authorized to, and nothing else.
    async fn authorize_roll(
        store: &Arc<dyn Store>,
        app: &str,
        replicas: impl IntoIterator<Item = String>,
    ) {
        let mut a = store.get("App", "default", app).await.unwrap();
        a.status["rolling"] = serde_json::json!(replicas.into_iter().collect::<Vec<_>>());
        store.update(a).await.unwrap();
    }

    #[tokio::test]
    async fn recreates_only_the_replicas_the_control_plane_authorized() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let rt = MockRuntime::default();
        ensure_node(&store, "node-a").await;
        place_app_img(&store, "web", 4, "node-a", "web:1").await;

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
            None,
        )
        .await
        .unwrap();
        assert_eq!(rt.list().await.len(), 4);

        // A new image makes all four outdated, but only two are authorized: exactly those
        // two go down, and the other two keep serving even though they are just as stale.
        place_app_img(&store, "web", 4, "node-a", "web:2").await;
        authorize_roll(&store, "web", ["web-1".to_string(), "web-3".to_string()]).await;
        let r = reconcile(
            &store,
            &rt,
            "node-a",
            &mut ip,
            &mut NetPolicy::new(),
            &mut hp,
            &no_volumes(),
            &HostPathPolicy::default(),
            None,
        )
        .await
        .unwrap();
        let still_up: BTreeSet<String> = rt.list().await.into_iter().map(|r| r.name).collect();
        assert_eq!(
            still_up,
            ["web-0".to_string(), "web-2".to_string()].into(),
            "only the authorized replicas were recreated"
        );
        assert_eq!(
            r.stale, still_up,
            "and the ones left running are reported as outdated, so the control plane \
             can authorize them next"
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
            None,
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

        // Update the image, then roll it the way the control plane does with the default
        // budget: authorize one outdated replica at a time. The App converges to web:2
        // and never drops below 2 replicas on the way.
        place_app_img(&store, "web", 3, "node-a", "web:2").await;
        for _ in 0..8 {
            let r = reconcile(
                &store,
                &rt,
                "node-a",
                &mut ip,
                &mut NetPolicy::new(),
                &mut hp,
                &no_volumes(),
                &HostPathPolicy::default(),
                None,
            )
            .await
            .unwrap();
            assert!(
                rt.list().await.len() >= 2,
                "at least 2 replicas stay up during the roll"
            );
            authorize_roll(&store, "web", r.stale.into_iter().take(1)).await;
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
            None,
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
            let r = reconcile(
                &store,
                &rt,
                "node-a",
                &mut ip,
                &mut NetPolicy::new(),
                &mut hp,
                &no_volumes(),
                &HostPathPolicy::default(),
                None,
            )
            .await
            .unwrap();
            authorize_roll(&store, "web", r.stale).await;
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
            // Deliberately NOT part of the fingerprint below: it is the same constant for
            // every sandbox, so hashing it could only ever cause a needless restart.
            gid: Some(21000),
            gpu: true,
            memory: Some(1073741824),
            cpus: Some(150),
            // `None` on purpose: an unmanaged sandbox must hash exactly as it did before any
            // of this existed, or upgrading the agent would roll every running replica in
            // the cluster.
            listen_ports: None,
            listen_self: false,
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

        // The App's ports decide which sockets get pre-bound, so changing them has to
        // recreate the replica.
        let mut listens = sb.clone();
        listens.listen_ports = Some(vec![(8080, 8080)]);
        assert_ne!(
            listens.config_hash(),
            sb.config_hash(),
            "a change to the App's declared ports must roll the replica"
        );

        // Being moved onto a different listen port is a different sandbox — a different
        // socket is pre-bound and a different port is allowed — so it must roll too.
        let mut moved = sb.clone();
        moved.listen_ports = Some(vec![(8080, 20000)]);
        assert_ne!(
            moved.config_hash(),
            listens.config_hash(),
            "a replica moved to a different listen port must roll"
        );

        // A replica that publishes ports and takes the handover — which is every replica in
        // every existing cluster — must canonicalize EXACTLY as it did before listen modes
        // and port mappings existed, or upgrading the agent recreates the whole fleet for
        // nothing. Asserted on the bytes rather than on a digest copied from this build,
        // which would only prove it had not changed since the day it was written down.
        let mut ho = sb.clone();
        ho.listen_ports = Some(vec![(8080, 8080), (443, 443)]);
        let canon = ho.canonical();
        assert!(
            canon.ends_with("listen-managed\nlisten\t443\nlisten\t8080\n"),
            "the handover form is no longer what it was; every sandbox would be recreated on \
             upgrade. Tail was: {:?}",
            &canon[canon.len().saturating_sub(60)..]
        );
        assert!(
            !canon.contains("listen-self"),
            "a handover replica must write nothing about the mode"
        );

        // Switching to self-bind IS a different profile and must roll.
        let mut selfb = ho.clone();
        selfb.listen_self = true;
        assert_ne!(
            selfb.config_hash(),
            ho.config_hash(),
            "changing how a replica gets its sockets must recreate it"
        );

        // Becoming managed at all is a different profile — every bind is denied — so it must
        // roll even when the port list is empty. Without the marker this would collide with
        // the unmanaged spec and the sandbox would keep running unconfined.
        let mut managed_none = sb.clone();
        managed_none.listen_ports = Some(Vec::new());
        assert_ne!(
            managed_none.config_hash(),
            sb.config_hash(),
            "managed-with-no-ports must not hash like unmanaged"
        );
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
            None,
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
            let r = reconcile(
                &store,
                &rt,
                "node-a",
                &mut ip,
                &mut NetPolicy::new(),
                &mut hp,
                &no_volumes(),
                &HostPathPolicy::default(),
                None,
            )
            .await
            .unwrap();
            authorize_roll(&store, "web", r.stale).await;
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
            None,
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
            None,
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
                None,
            )
            .await
            .unwrap()
            .actions,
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
                None,
            )
            .await
            .unwrap()
            .actions,
            0
        );
    }
}
