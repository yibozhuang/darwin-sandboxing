//! Named container instances — a running sandbox created from a keg image.
//!
//! Records live under `~/.keg/containers/<name>.json` with a persistent unpacked
//! bundle; lifecycle ops (`ps`/`logs`/`stop`/`exec`/`stats`/`rm`/`restart`)
//! delegate to dsbx using the instance name as the dsbx sandbox id. This is the
//! abstraction a compose-style manager would orchestrate.

use crate::runtime::{self, RunOpts};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Serializes bundle materialization so two concurrent create/restart cycles for the same
/// instance can't `remove_dir_all` + re-unpack each other's tree, which would expose a
/// partially-unpacked bundle to the exec. A large image takes several seconds to unpack, so the
/// window is wide; one lock per process suffices, since a node materializes replicas serially.
fn materialize_lock() -> &'static Mutex<()> {
    static L: OnceLock<Mutex<()>> = OnceLock::new();
    L.get_or_init(|| Mutex::new(()))
}

/// Written into a bundle once it is fully unpacked (after an atomic rename), so its presence
/// proves the tree is whole. Used to decide whether a restart can reuse the bundle.
const COMPLETE_MARKER: &str = ".keg-complete";

/// True if `bundle` holds a fully-unpacked image (the completion marker only exists on a
/// complete tree — it is written into staging *before* the atomic rename into place).
pub fn bundle_complete(bundle: &Path) -> bool {
    bundle.join(COMPLETE_MARKER).exists()
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Instance {
    pub name: String,
    pub image: String,
    /// The manifest digest the bundle was unpacked from ("sha256:<hex>"). Used to decide whether
    /// a restart can reuse the bundle or must re-pull (the image ref alone is ambiguous — a tag
    /// can be re-pushed to new content). Empty on records written before this field existed.
    #[serde(default)]
    pub digest: String,
    pub bundle: PathBuf,
    pub created: u64,
    #[serde(default)]
    pub opts: RunOpts,
}

fn home() -> PathBuf {
    crate::store::root()
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("/tmp/.keg"))
}

/// Where unpacked bundles and their records live.
///
/// As root this is a **system** path rather than one under `$HOME`. A node's daemons run
/// with `HOME=/var/root`, mode `0750`, and a sandbox that drops to its own uid cannot
/// traverse it — so it could not reach its own bundle, however the bundle itself is owned.
/// Chowning the bundle is not enough when the path to it is closed.
///
/// Only the *containers* directory moves. The image store keeps its `$HOME` location: a
/// sandbox never reads the store, only the bundle unpacked from it, so moving the store too
/// would orphan every already-pulled image for no benefit.
fn containers_dir() -> PathBuf {
    if crate::network::is_root() {
        return PathBuf::from("/var/db/dsbx/containers");
    }
    home().join("containers")
}

fn record_path(name: &str) -> PathBuf {
    containers_dir().join(format!("{name}.json"))
}

fn legacy_containers_dir() -> PathBuf {
    home().join("containers")
}

fn read_instance(dir: &Path, current: &Path, name: &str) -> Option<Instance> {
    if !valid_name(name) {
        return None;
    }
    let mut inst: Instance =
        serde_json::from_slice(&std::fs::read(dir.join(format!("{name}.json"))).ok()?).ok()?;
    if inst.name != name {
        return None;
    }
    // Recover a crash between moving a stopped bundle and publishing its new record.
    if dir != current && inst.bundle == dir.join(name).join("bundle") && !inst.bundle.exists() {
        let moved = current.join(name).join("bundle");
        if bundle_complete(&moved) {
            inst.bundle = moved;
        }
    }
    Some(inst)
}

fn list_in(current: &Path, legacy: &Path) -> Vec<Instance> {
    let mut out = BTreeMap::new();
    for dir in [legacy, current] {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for e in entries.flatten() {
                let path = e.path();
                if path.extension().and_then(|s| s.to_str()) == Some("json") {
                    if let Some(name) = path.file_stem().and_then(|s| s.to_str()) {
                        if let Some(inst) = read_instance(dir, current, name) {
                            out.insert(inst.name.clone(), inst);
                        }
                    }
                }
            }
        }
    }
    out.into_values().collect()
}

fn write_record_at(dir: &Path, inst: &Instance) -> Result<()> {
    use std::io::Write;
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("{}.json", inst.name));
    let tmp = path.with_extension("json.tmp");
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(&serde_json::to_vec_pretty(inst)?)?;
    file.sync_all()?;
    std::fs::rename(tmp, path)?;
    Ok(())
}

/// Move only a STOPPED legacy instance. Running instances keep their paths until their
/// normal restart, so open files, cwd and the existing sandbox profile remain valid.
fn migrate_stopped(inst: &mut Instance, current: &Path, legacy: &Path) -> Result<()> {
    if current == legacy {
        return Ok(());
    }
    let old = legacy.join(&inst.name);
    let new = current.join(&inst.name);
    if inst.bundle == old.join("bundle") {
        std::fs::create_dir_all(current)?;
        if new.exists() {
            bail!(
                "both legacy and current bundles exist for {}; refusing to overwrite either",
                inst.name
            );
        }
        std::fs::rename(&old, &new).context("moving stopped container to the system directory")?;
        inst.bundle = new.join("bundle");
    }
    if inst.bundle == new.join("bundle") {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(current, std::fs::Permissions::from_mode(0o755))?;
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755))?;
        write_record_at(current, inst)?;
        let old_record = legacy.join(format!("{}.json", inst.name));
        if old_record.exists() {
            std::fs::remove_file(old_record)?;
        }
    }
    Ok(())
}

/// A container name becomes a path component: `~/.keg/containers/<name>`, its bundle dir, and
/// the dsbx sandbox id. A `/` or `..` in it would make `create`/`remove` operate (including
/// `remove_dir_all`) on a directory *outside* the container store — arbitrary deletion/write.
/// So reject anything that isn't a single, safe path segment. Defense in depth: callers may
/// validates resource names at the apiserver, but keg is also a standalone CLI.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && !name.contains('/')
        && !name.contains("..")
        && !name.starts_with('.')
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn get(name: &str) -> Option<Instance> {
    let current = containers_dir();
    read_instance(&current, &current, name)
        .or_else(|| read_instance(&legacy_containers_dir(), &current, name))
}

pub fn list() -> Vec<Instance> {
    list_in(&containers_dir(), &legacy_containers_dir())
}

/// Hand an unpacked bundle to the uid the sandbox runs as.
///
/// The bundle is written by whoever launches — root, on a node — but a sandbox that drops
/// to its own uid still has to read and execute everything in it, and plenty of workloads
/// write inside it too (a virtualenv, a cache, a lock file). Left root-owned, those fail.
/// Recursive, and done once at unpack rather than on every start: a large image is a lot of
/// files, and the ownership only changes when the uid does.
fn chown_bundle(dir: &Path, uid: u32, gid: Option<u32>) {
    fn walk(p: &Path, uid: u32, gid: Option<u32>) {
        let _ = std::os::unix::fs::lchown(p, Some(uid), gid);
        if p.is_dir() && !p.is_symlink() {
            if let Ok(entries) = std::fs::read_dir(p) {
                for e in entries.flatten() {
                    walk(&e.path(), uid, gid);
                }
            }
        }
    }
    walk(dir, uid, gid);
}

/// Create + start a detached instance named `name` from `image`.
pub fn create(name: &str, image: &str, opts: &RunOpts) -> Result<Instance> {
    if !valid_name(name) {
        bail!("invalid container name {name:?}: must be a single path-safe segment");
    }
    let _lk = materialize_lock().lock().unwrap();
    if get(name).is_some() {
        bail!("a container named '{name}' already exists (keg rm {name} first)");
    }
    let dir = containers_dir().join(name);
    let bundle = dir.join("bundle");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    // The sandbox has to traverse this to reach its bundle, and it may not be the user who
    // created it. Search-only for everyone else; the bundle inside is what gets handed over.
    if crate::network::is_root() {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(containers_dir(), std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755));
    }
    // Unpack into a staging dir, mark it complete, then atomically rename into place, so a
    // reader (or a racing restart) never observes a half-populated `bundle/`. Without this,
    // a large image's multi-second unpack could be exec'd before every file existed.
    let staging = dir.join("staging");
    let _ = std::fs::remove_dir_all(&staging);
    let digest = runtime::unpack_image(image, &staging)?;
    std::fs::write(staging.join(COMPLETE_MARKER), image.as_bytes())?;
    std::fs::rename(&staging, &bundle)?;
    if let Some(uid) = opts.uid {
        chown_bundle(&bundle, uid, opts.gid);
    }
    runtime::run_detached(&bundle, name, opts)?;
    let inst = Instance {
        name: name.to_string(),
        image: image.to_string(),
        digest,
        bundle,
        created: now(),
        opts: opts.clone(),
    };
    write_record_at(&containers_dir(), &inst)?;
    Ok(inst)
}

/// Live (status, pid) for an instance, via `dsbx state <id> --json`.
pub fn status(name: &str) -> (String, String) {
    let out = std::process::Command::new(runtime::locate_dsbx())
        .arg("state")
        .arg(name)
        .arg("--json")
        .output();
    if let Ok(o) = out {
        if o.status.success() {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&o.stdout) {
                let st = v["status"].as_str().unwrap_or("?").to_string();
                let pid = v["pid"]
                    .as_i64()
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".into());
                return (st, pid);
            }
        }
    }
    ("unknown".into(), "-".into())
}

/// Forward a dsbx subcommand to an instance's id: `dsbx <sub> <id> <rest…>`.
pub fn forward(name: &str, sub: &str, rest: &[String]) -> Result<()> {
    let inst = get(name).with_context(|| format!("no such container: {name}"))?;
    let st = std::process::Command::new(runtime::locate_dsbx())
        .arg(sub)
        .arg(&inst.name)
        .args(rest)
        .status()?;
    if !st.success() {
        bail!("dsbx {sub} failed for {name}");
    }
    Ok(())
}

/// Stop (delete) the dsbx sandbox and restart it from the persistent bundle.
pub fn restart(name: &str) -> Result<()> {
    let inst = get(name).with_context(|| format!("no such container: {name}"))?;
    restart_with(name, &inst.opts)
}

/// Require successful deletion, or a successful inventory proving the state is already
/// absent. Failure to launch/query the runtime is never proof that a bundle is idle.
fn delete_state(name: &str, force: bool) -> Result<()> {
    let mut cmd = std::process::Command::new(runtime::locate_dsbx());
    cmd.arg("delete").arg(name);
    if force {
        cmd.arg("--force");
    }
    if cmd.status()?.success() {
        return Ok(());
    }
    let out = std::process::Command::new(runtime::locate_dsbx())
        .args(["list", "--json"])
        .output()?;
    anyhow::ensure!(
        out.status.success(),
        "could not verify stopped state for {name}"
    );
    let states: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout)?;
    anyhow::ensure!(
        !states
            .iter()
            .any(|state| state["id"].as_str() == Some(name)),
        "sandbox {name} could not be deleted; keeping its bundle"
    );
    Ok(())
}

/// Restart from the persistent (already-unpacked) bundle with `opts` — no re-unpack. This is
/// the crash-restart path: reusing the bundle avoids re-materializing a large image on every
/// restart (wasteful) and, crucially, avoids racing the exec against a partial re-unpack.
/// `opts` is persisted so an updated spec (e.g. new env) takes effect on the restart.
pub fn restart_with(name: &str, opts: &RunOpts) -> Result<()> {
    let _lk = materialize_lock().lock().unwrap();
    let mut inst = get(name).with_context(|| format!("no such container: {name}"))?;
    delete_state(name, true)?;
    migrate_stopped(&mut inst, &containers_dir(), &legacy_containers_dir())?;
    // Only when the uid actually changed — the bundle was handed over at unpack, and a
    // recursive chown of a large image on every crash-restart would be pure cost.
    if let Some(uid) = opts.uid {
        if inst.opts.uid != Some(uid) || inst.opts.gid != opts.gid {
            chown_bundle(&inst.bundle, uid, opts.gid);
        }
    }
    runtime::run_detached(&inst.bundle, name, opts)?;
    inst.opts = opts.clone();
    write_record_at(&containers_dir(), &inst)?;
    Ok(())
}

/// Remove an instance: delete its dsbx sandbox + bundle + record.
pub fn remove(name: &str, force: bool) -> Result<()> {
    if !valid_name(name) {
        bail!("invalid container name {name:?}: must be a single path-safe segment");
    }
    get(name).with_context(|| format!("no such container: {name}"))?;
    delete_state(name, force)?;
    let _ = std::fs::remove_dir_all(containers_dir().join(name));
    let _ = std::fs::remove_file(record_path(name));
    let legacy = legacy_containers_dir();
    if legacy != containers_dir() {
        let _ = std::fs::remove_dir_all(legacy.join(name));
        let _ = std::fs::remove_file(legacy.join(format!("{name}.json")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_instances_stay_visible_until_their_bundle_can_move() {
        let root = std::env::temp_dir().join(format!("keg-migrate-{}", std::process::id()));
        let legacy = root.join("legacy");
        let current = root.join("current");
        let bundle = legacy.join("web-0/bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::write(bundle.join(COMPLETE_MARKER), b"web:1").unwrap();
        std::fs::write(bundle.join("data"), b"persistent data").unwrap();
        let mut inst = Instance {
            name: "web-0".into(),
            image: "web:1".into(),
            digest: "digest".into(),
            bundle: bundle.clone(),
            created: 1,
            opts: RunOpts::default(),
        };
        write_record_at(&legacy, &inst).unwrap();
        assert_eq!(list_in(&current, &legacy)[0].bundle, bundle);
        assert!(bundle.exists(), "discovery must not move a running bundle");
        // Simulate a crash after the atomic move, before the new record was written.
        std::fs::create_dir_all(&current).unwrap();
        std::fs::rename(legacy.join("web-0"), current.join("web-0")).unwrap();
        inst = read_instance(&legacy, &current, "web-0").unwrap();
        assert_eq!(inst.bundle, current.join("web-0/bundle"));
        migrate_stopped(&mut inst, &current, &legacy).unwrap();
        migrate_stopped(&mut inst, &current, &legacy).unwrap();
        assert_eq!(list_in(&current, &legacy).len(), 1);
        assert!(!legacy.join("web-0.json").exists());
        assert_eq!(
            std::fs::read(inst.bundle.join("data")).unwrap(),
            b"persistent data"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bundle_migration_refuses_to_overwrite_existing_data() {
        let root =
            std::env::temp_dir().join(format!("keg-migrate-conflict-{}", std::process::id()));
        let legacy = root.join("legacy");
        let current = root.join("current");
        std::fs::create_dir_all(legacy.join("web-0/bundle")).unwrap();
        std::fs::create_dir_all(current.join("web-0/bundle")).unwrap();
        let mut inst = Instance {
            name: "web-0".into(),
            image: "web:1".into(),
            digest: String::new(),
            bundle: legacy.join("web-0/bundle"),
            created: 1,
            opts: RunOpts::default(),
        };
        assert!(migrate_stopped(&mut inst, &current, &legacy).is_err());
        assert!(inst.bundle.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A crash-restart may reuse the on-disk bundle only when it is whole. The completion
    /// marker is written into staging *before* the atomic rename into place, so its presence
    /// proves the tree finished unpacking — a half-unpacked bundle (marker absent) must not
    /// be reused, or the exec could race a partial tree.
    #[test]
    fn bundle_complete_tracks_the_completion_marker() {
        let dir = std::env::temp_dir().join(format!("keg-bundle-{}", std::process::id()));
        let bundle = dir.join("bundle");
        std::fs::create_dir_all(&bundle).unwrap();

        // Files present but no marker yet = a partial/mid-unpack bundle: not reusable.
        std::fs::write(bundle.join("config.json"), "{}").unwrap();
        assert!(
            !bundle_complete(&bundle),
            "a bundle without the marker must not be treated as complete"
        );

        // Marker written (as the last step) = whole tree, reusable.
        std::fs::write(bundle.join(COMPLETE_MARKER), b"img:1").unwrap();
        assert!(bundle_complete(&bundle));

        // A path that doesn't exist at all is not complete.
        assert!(!bundle_complete(&dir.join("nope")));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn valid_name_blocks_path_traversal() {
        for ok in ["web-0", "db", "app.replica-3", "x"] {
            assert!(valid_name(ok), "{ok} should be valid");
        }
        // These would escape ~/.keg/containers via join() -> arbitrary remove_dir_all/unpack.
        for bad in [
            "",
            "../../tmp/x",
            "a/b",
            "..",
            "foo/..",
            ".hidden",
            "x/../../etc",
        ] {
            assert!(!valid_name(bad), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn create_and_remove_reject_a_traversal_name() {
        let opts = RunOpts::default();
        // (Instance isn't Debug, so match rather than unwrap_err.)
        match create("../../../tmp/keg-pwn-0", "img:1", &opts) {
            Err(e) => assert!(
                e.to_string().contains("invalid container name"),
                "create error should name the cause, got: {e}"
            ),
            Ok(_) => panic!("create must refuse a traversal name"),
        }
        let e = remove("../../../tmp/keg-pwn-0", true).unwrap_err();
        assert!(
            e.to_string().contains("invalid container name"),
            "remove must refuse a traversal name, got: {e}"
        );
    }
}
