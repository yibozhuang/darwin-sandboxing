//! Named container instances — a running sandbox created from a keg image.
//!
//! Records live under `~/.keg/containers/<name>.json` with a persistent unpacked
//! bundle; lifecycle ops (`ps`/`logs`/`stop`/`exec`/`stats`/`rm`/`restart`)
//! delegate to dsbx using the instance name as the dsbx sandbox id. This is the
//! abstraction a compose-style manager would orchestrate.

use crate::runtime::{self, RunOpts};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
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
    serde_json::from_slice(&std::fs::read(record_path(name)).ok()?).ok()
}

pub fn list() -> Vec<Instance> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(containers_dir()) {
        for e in entries.flatten() {
            if e.path().extension().and_then(|s| s.to_str()) == Some("json") {
                if let Ok(b) = std::fs::read(e.path()) {
                    if let Ok(i) = serde_json::from_slice::<Instance>(&b) {
                        out.push(i);
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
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
    std::fs::write(record_path(name), serde_json::to_vec_pretty(&inst)?)?;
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

/// Restart from the persistent (already-unpacked) bundle with `opts` — no re-unpack. This is
/// the crash-restart path: reusing the bundle avoids re-materializing a large image on every
/// restart (wasteful) and, crucially, avoids racing the exec against a partial re-unpack.
/// `opts` is persisted so an updated spec (e.g. new env) takes effect on the restart.
pub fn restart_with(name: &str, opts: &RunOpts) -> Result<()> {
    let _lk = materialize_lock().lock().unwrap();
    let mut inst = get(name).with_context(|| format!("no such container: {name}"))?;
    let _ = std::process::Command::new(runtime::locate_dsbx())
        .arg("delete")
        .arg(name)
        .arg("--force")
        .status();
    // Only when the uid actually changed — the bundle was handed over at unpack, and a
    // recursive chown of a large image on every crash-restart would be pure cost.
    if let Some(uid) = opts.uid {
        if inst.opts.uid != Some(uid) {
            chown_bundle(&inst.bundle, uid, opts.gid);
        }
    }
    runtime::run_detached(&inst.bundle, name, opts)?;
    inst.opts = opts.clone();
    let _ = std::fs::write(record_path(name), serde_json::to_vec_pretty(&inst)?);
    Ok(())
}

/// Remove an instance: delete its dsbx sandbox + bundle + record.
pub fn remove(name: &str, force: bool) -> Result<()> {
    if !valid_name(name) {
        bail!("invalid container name {name:?}: must be a single path-safe segment");
    }
    get(name).with_context(|| format!("no such container: {name}"))?;
    let mut c = std::process::Command::new(runtime::locate_dsbx());
    c.arg("delete").arg(name);
    if force {
        c.arg("--force");
    }
    let _ = c.status();
    let _ = std::fs::remove_dir_all(containers_dir().join(name));
    let _ = std::fs::remove_file(record_path(name));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
