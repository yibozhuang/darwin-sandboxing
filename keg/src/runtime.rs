// SPDX-License-Identifier: MIT

//! High-level operations over the runtime + registry + store: locating dsbx,
//! resolving/pulling/pushing images, and running an unpacked bundle. Kept as a
//! library module so other front-ends (a compose tool, a server) can reuse it.

use crate::{image, registry, store};
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// Find the dsbx binary: $DSBX_BIN, then next to this executable, then PATH.
pub fn locate_dsbx() -> PathBuf {
    if let Ok(p) = std::env::var("DSBX_BIN") {
        return PathBuf::from(p);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sib = dir.join("dsbx");
            if sib.exists() {
                return sib;
            }
        }
    }
    PathBuf::from("dsbx")
}

/// The group every sandbox shares, so a *shared* resource stays shared even when each
/// sandbox has its own uid. Unique uid = a distinct identity to police; common gid = the
/// asset cache below is still writable by all of them.
pub const SANDBOX_GID: u32 = 21000;

/// Persistent on-host weights cache, shared across runs (kept out of the image).
///
/// As root this is a **system** path, not one under `$HOME`. Root's home is `/var/root`,
/// mode `0750`, which a sandbox running as its own uid cannot even traverse — so a cache
/// there would be unreachable, and a large-asset workload would re-download its weights on
/// every start (or simply fail). See [`ensure_model_cache`] for the ownership.
pub fn model_cache() -> PathBuf {
    if crate::network::is_root() {
        return PathBuf::from("/var/db/dsbx/models");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".cache").join("dsbx-models")
}

/// Create the asset cache so every sandbox can write it despite each having its own uid:
/// group [`SANDBOX_GID`], mode `2775`. The setgid bit is the load-bearing part — without it
/// a file one sandbox creates belongs to *its* group, and the next sandbox cannot replace it.
pub fn ensure_model_cache() -> Result<PathBuf> {
    let dir = model_cache();
    std::fs::create_dir_all(&dir)?;
    if crate::network::is_root() {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::os::unix::fs::chown(&dir, Some(0), Some(SANDBOX_GID));
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o2775));
    }
    Ok(dir)
}

/// Expand ${BUNDLE} / ${MODEL_CACHE} in the bundle's policy.toml; return the
/// path to the expanded policy written alongside it.
pub fn expand_policy(bundle: &Path, cache: &Path) -> Result<PathBuf> {
    let src = std::fs::read_to_string(bundle.join("policy.toml"))?;
    let out = src
        .replace("${BUNDLE}", &bundle.to_string_lossy())
        .replace("${MODEL_CACHE}", &cache.to_string_lossy());
    let path = bundle.join(".policy.expanded.toml");
    std::fs::write(&path, out)?;
    Ok(path)
}

/// Per-run overrides applied on top of the image's policy.
#[derive(Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct RunOpts {
    pub env: Vec<String>,       // KEY=VAL, appended/override
    pub mounts: Vec<String>,    // host paths shared read+write
    pub mounts_ro: Vec<String>, // host paths shared read-only
    pub command: Vec<String>,   // override command + args
    pub memory: Option<u64>,    // bytes
    pub cpus: Option<u32>,      // percent of one core
    pub network: bool,          // force allow_network (all)
    pub ports: Vec<u16>,        // allow only these outbound TCP ports
    pub gpu: bool,              // force allow_gpu
    pub strict: bool,           // strict lockdown (also denies mach-lookup)
    pub show_procs: bool,       // disable the default process-hiding
    #[serde(default)]
    pub restart: Option<String>, // auto-restart policy (detached): on-failure/always/...
    #[serde(default)]
    pub uid: Option<u32>, // drop to this uid (per-sandbox identity; needs root)
    #[serde(default)]
    pub gid: Option<u32>, // …and this gid, shared so a shared cache stays writable
    /// `Some` = the caller manages listening: these ports are bound on the sandbox's own
    /// address and handed to it, and every other IP bind is denied. `None` = unmanaged.
    ///
    /// Each entry is `(port, bind)` — the port the process asks for, and the port its socket
    /// is actually bound to. They are the same unless the caller had to place the socket
    /// somewhere else because a co-located sandbox already held the port; the process is
    /// handed a socket when it asks for the port it expects either way.
    #[serde(default)]
    pub listen_ports: Option<Vec<(u16, u16)>>,
    /// Let the process bind those ports itself, instead of being handed already-bound
    /// sockets.
    ///
    /// The handover is the stronger arrangement and stays the default, but it only reaches a
    /// process the bind interposer can be injected into — and macOS strips the injection from
    /// binaries it protects, for their whole process tree. A workload entered through one
    /// cannot listen at all otherwise.
    ///
    /// The profile still permits nothing but the listed ports. It cannot restrict which
    /// *address* they are bound on, though, so only set this where the ports handed to this
    /// sandbox are used by nothing else on the machine.
    #[serde(default)]
    pub listen_self: bool,
}

fn append_arr(t: &mut toml::Table, key: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    let mut a: Vec<toml::Value> = t
        .get(key)
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    a.extend(items.iter().map(|s| toml::Value::from(s.clone())));
    t.insert(key.into(), a.into());
}

/// Rewrite an expanded policy.toml in place with the run overrides.
pub fn apply_opts(policy: &Path, o: &RunOpts) -> Result<()> {
    let mut doc: toml::Table = toml::from_str(&std::fs::read_to_string(policy)?)?;
    // Default the working directory to the bundle when the image didn't set one
    // (images built from an explicit `CMD` don't). Otherwise the child inherits
    // whatever cwd the caller had, which the host-data seal denies — `getcwd()` then
    // fails with EPERM, breaking any runtime that resolves its working directory at
    // startup. The bundle is always carved out, so it is a cwd the sandbox can resolve.
    if !doc.contains_key("cwd") {
        if let Some(bundle) = policy.parent() {
            doc.insert("cwd".into(), bundle.to_string_lossy().into_owned().into());
        }
    }
    if let Some((cmd, args)) = o.command.split_first() {
        doc.insert("command".into(), cmd.clone().into());
        doc.insert("args".into(), args.to_vec().into());
    }
    if !o.env.is_empty() {
        let mut env: Vec<toml::Value> = doc
            .get("env")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        env.extend(o.env.iter().map(|e| toml::Value::from(e.clone())));
        doc.insert("env".into(), env.into());
    }
    if let Some(r) = &o.restart {
        doc.insert("restart".into(), r.clone().into());
    }
    let iso = doc
        .entry("isolation".to_string())
        .or_insert_with(|| toml::Value::Table(Default::default()));
    if let Some(t) = iso.as_table_mut() {
        if let Some(uid) = o.uid {
            t.insert("uid".into(), (uid as i64).into());
        }
        if let Some(gid) = o.gid {
            t.insert("gid".into(), (gid as i64).into());
        }
        if o.network {
            t.insert("allow_network".into(), true.into());
        }
        if o.gpu {
            t.insert("allow_gpu".into(), true.into());
        }
        if o.strict {
            t.insert("strict".into(), true.into());
        }
        if o.show_procs {
            // override the secure default
            t.insert("hide_processes".into(), false.into());
        }
        if !o.ports.is_empty() {
            let mut p: Vec<toml::Value> = t
                .get("network_ports")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            p.extend(o.ports.iter().map(|n| toml::Value::from(*n as i64)));
            t.insert("network_ports".into(), p.into());
        }
        // Which ports this sandbox may listen on. Set by a caller that co-locates sandboxes
        // on their own addresses: dsbx pre-binds these and denies every other bind, so a
        // sandbox reaches its own ports only through the sockets handed to it and cannot
        // take a neighbour's. Emitted even when empty — the key's *presence* is what says
        // "managed", and an empty list legitimately means "listens on nothing".
        if let Some(ports) = &o.listen_ports {
            // A bare number in the ordinary case, where the socket sits on the port callers
            // use; the two-field form only when they differ, so a policy file stays readable
            // and an existing one keeps its meaning.
            let p: Vec<toml::Value> = ports
                .iter()
                .map(|(port, bind)| {
                    if port == bind {
                        toml::Value::from(*port as i64)
                    } else {
                        let mut m = toml::map::Map::new();
                        m.insert("port".into(), toml::Value::from(*port as i64));
                        m.insert("bind".into(), toml::Value::from(*bind as i64));
                        toml::Value::Table(m)
                    }
                })
                .collect();
            t.insert("listen_ports".into(), p.into());
            // Only meaningful alongside the ports, and only worth writing when it differs
            // from the default — a policy file that says nothing still means handover.
            if o.listen_self {
                t.insert("listen_mode".into(), toml::Value::from("self"));
            }
        }
        // Writes the workload needs. These only take effect where they fall inside
        // what the run grants (see run_args) — the policy can narrow, never widen.
        let mut writes = o.mounts.clone();
        writes.push(model_cache().to_string_lossy().into_owned());
        append_arr(t, "allow_write", &writes);
    }
    if o.memory.is_some() || o.cpus.is_some() {
        let lim = doc
            .entry("limits".to_string())
            .or_insert_with(|| toml::Value::Table(Default::default()));
        if let Some(t) = lim.as_table_mut() {
            if let Some(m) = o.memory {
                t.insert("memory_bytes".into(), (m as i64).into());
            }
            if let Some(c) = o.cpus {
                t.insert("cpu_percent".into(), (c as i64).into());
            }
        }
    }
    std::fs::write(policy, toml::to_string(&doc)?)?;
    Ok(())
}

/// Expand the bundle's policy (${BUNDLE}/${MODEL_CACHE}) and apply run overrides;
/// returns the expanded policy path (None for a bundle-mode image without one).
pub fn prepare_policy(bundle: &Path, opts: &RunOpts) -> Result<Option<PathBuf>> {
    if !bundle.join("policy.toml").exists() {
        return Ok(None);
    }
    let cache = ensure_model_cache()?;
    let policy = expand_policy(bundle, &cache)?;
    apply_opts(&policy, opts)?;
    Ok(Some(policy))
}

/// Build the dsbx args (after `run`) for a prepared bundle: `-p <policy>` or `-b <bundle>`.
fn run_args(bundle: &Path, policy: &Option<PathBuf>, opts: &RunOpts) -> Vec<std::ffi::OsString> {
    let mut args: Vec<std::ffi::OsString> = match policy {
        Some(p) => vec!["-p".into(), p.clone().into_os_string()],
        None => vec!["-b".into(), bundle.as_os_str().to_owned()],
    };
    fn push(args: &mut Vec<std::ffi::OsString>, flag: &str, v: std::ffi::OsString) {
        args.push(flag.into());
        args.push(v);
    }
    // What a container may touch, declared here on the COMMAND LINE — the trusted
    // channel. Everything else is denied by default (content and existence), and the
    // image's own policy can only narrow this, never widen it.
    //
    // Grant exactly what the container legitimately owns: its rootfs, the shared
    // asset cache, and whatever the caller shared with -v.
    push(&mut args, "--allow-rw", bundle.as_os_str().to_owned());
    // The asset cache is granted to every container so a launcher can fetch into
    // ${MODEL_CACHE}. NOTE: it is SHARED — containers can read and overwrite each
    // other's cached assets. Fine for a single user; give tenants separate caches
    // before running mutually-untrusted workloads on one node.
    push(&mut args, "--allow-rw", model_cache().into_os_string());
    for m in &opts.mounts {
        push(&mut args, "--allow-rw", m.into()); // -v PATH
    }
    for m in &opts.mounts_ro {
        push(&mut args, "--allow-ro", m.into()); // -v PATH:ro
    }
    args
}

/// Run an unpacked bundle foreground with dsbx (pre-fetch + expansion + overrides).
pub fn run_bundle(bundle: &Path, opts: &RunOpts) -> Result<()> {
    let dsbx = locate_dsbx();
    let policy = prepare_policy(bundle, opts)?;
    let status = std::process::Command::new(&dsbx)
        .arg("run")
        .args(run_args(bundle, &policy, opts))
        .status()
        .with_context(|| format!("running {}", dsbx.display()))?;
    if !status.success() {
        anyhow::bail!("dsbx exited with {status}");
    }
    Ok(())
}

/// Run an unpacked bundle detached; returns the dsbx sandbox id.
pub fn run_detached(bundle: &Path, name: &str, opts: &RunOpts) -> Result<String> {
    let dsbx = locate_dsbx();
    let policy = prepare_policy(bundle, opts)?;
    let out = std::process::Command::new(&dsbx)
        .arg("run")
        .arg("-d")
        .arg("--id")
        .arg(name)
        .args(run_args(bundle, &policy, opts))
        .output()
        .with_context(|| format!("running {}", dsbx.display()))?;
    if !out.status.success() {
        anyhow::bail!(
            "dsbx run -d failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The manifest digest `image` currently resolves to ("sha256:<hex>"), or `None` if it can't be
/// determined. A **registry ref is re-checked against the registry**, so a re-pushed tag is
/// detected as a new digest; a local oci-layout uses its recorded digest. Falls back to the
/// store's cached tag→digest when the registry is unreachable, so an offline restart can still
/// reuse a previously-pulled image. This is the cache key for "reuse vs. re-pull" decisions.
pub fn resolve_digest(image: &str) -> Option<String> {
    let local = Path::new(image);
    if local.join("oci-layout").exists() {
        let idx: serde_json::Value =
            serde_json::from_slice(&std::fs::read(local.join("index.json")).ok()?).ok()?;
        return idx["manifests"][0]["digest"].as_str().map(String::from);
    }
    let r = registry::parse_reference(image);
    let mut c = registry::Client::new(&r, creds_from_env());
    if c.authenticate(&format!("repository:{}:pull", r.repository))
        .is_ok()
    {
        if let Ok((bytes, _)) = c.get_manifest(&r.tag) {
            return Some(format!("sha256:{}", image::sha256_hex(&bytes)));
        }
    }
    // Registry unreachable / unauthorized -> fall back to what we last pulled for this tag.
    store::find(image)
}

/// Unpack an image (stored tag, local oci-layout, or registry ref) into `bundle`; returns the
/// manifest digest that was materialized. The store is reused **only if it already holds the
/// digest the ref points at now** — so a re-pushed tag (same tag, new digest) is re-pulled
/// rather than served stale.
pub fn unpack_image(image: &str, bundle: &Path) -> Result<String> {
    let local = Path::new(image);
    if local.join("oci-layout").exists() {
        image::load(local, bundle)?;
        return Ok(resolve_digest(image).unwrap_or_default());
    }
    if let Some(digest) = resolve_digest(image) {
        if store::has_manifest(&digest) {
            image::load_manifest(&store::root(), &digest, bundle)?;
            return Ok(digest);
        }
    }
    // Not cached, or the tag now points at a digest we don't have -> (re-)pull it.
    let layout = bundle.with_extension("layout");
    pull(image, &layout)?;
    let _ = store::add(image, &layout);
    image::load(&layout, bundle)?;
    let _ = std::fs::remove_dir_all(&layout);
    Ok(store::find(image).unwrap_or_default())
}

/// One-shot foreground run: resolve + unpack to a temp bundle and run.
pub fn run_image(image: &str, opts: &RunOpts) -> Result<()> {
    let tmp = std::env::temp_dir().join(format!("keg-run-{}", std::process::id()));
    let bundle = tmp.join("bundle");
    let _ = std::fs::remove_dir_all(&tmp);
    unpack_image(image, &bundle)?;
    let r = run_bundle(&bundle, opts);
    let _ = std::fs::remove_dir_all(&tmp);
    r
}

fn keg_home() -> PathBuf {
    store::root()
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("/tmp/.keg"))
}

fn auth_path() -> PathBuf {
    keg_home().join("auth.json")
}

/// Build cache: a map of build-input hash -> manifest digest, so an unchanged
/// Dsbxfile reuses the already-stored image instead of re-running its steps.
pub fn build_cache_lookup(key: &str) -> Option<String> {
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(keg_home().join("buildcache.json")).ok()?).ok()?;
    v.get(key)?.as_str().map(String::from)
}

pub fn build_cache_record(key: &str, manifest_digest: &str) {
    let path = keg_home().join("buildcache.json");
    let mut v: serde_json::Value = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_else(|| serde_json::json!({}));
    v[key] = serde_json::Value::from(manifest_digest);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(&v) {
        let _ = std::fs::write(&path, bytes);
    }
}

/// Credentials: $KEG_USER/$KEG_PASS first, else a `keg login`-stored auth file.
pub fn creds_from_env() -> Option<(String, String)> {
    if let (Ok(u), Ok(p)) = (std::env::var("KEG_USER"), std::env::var("KEG_PASS")) {
        return Some((u, p));
    }
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(auth_path()).ok()?).ok()?;
    Some((
        v["user"].as_str()?.to_string(),
        v["token"].as_str()?.to_string(),
    ))
}

/// Store registry credentials in `~/.keg/auth.json` (0600). Never baked into images.
pub fn login(user: &str, token: &str) -> Result<()> {
    let path = auth_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let body = serde_json::json!({ "user": user, "token": token });
    std::fs::write(&path, serde_json::to_vec_pretty(&body)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Write a single-image oci-layout for `image` (by manifest digest) into `dest`.
fn export_layout(src: &Path, manifest_digest: &str, reference: &str, dest: &Path) -> Result<()> {
    std::fs::create_dir_all(dest)?;
    let mbytes = image::read_blob(src, manifest_digest)?;
    let manifest: serde_json::Value = serde_json::from_slice(&mbytes)?;
    let copy = |digest: &str| -> Result<()> {
        let data = image::read_blob(src, digest)?;
        image::write_blob(dest, &data)?;
        Ok(())
    };
    copy(
        manifest["config"]["digest"]
            .as_str()
            .context("no config digest")?,
    )?;
    for layer in manifest["layers"].as_array().context("no layers")? {
        copy(layer["digest"].as_str().context("layer digest")?)?;
    }
    let (mdigest, msize) = image::write_blob(dest, &mbytes)?;
    std::fs::write(dest.join("oci-layout"), r#"{"imageLayoutVersion":"1.0.0"}"#)?;
    let mt = manifest["mediaType"].as_str().unwrap_or(image::MT_MANIFEST);
    let index = serde_json::json!({
        "schemaVersion": 2, "mediaType": image::MT_INDEX,
        "manifests": [ { "mediaType": mt, "digest": mdigest, "size": msize,
            "annotations": { "org.opencontainers.image.ref.name": reference } } ],
    });
    std::fs::write(dest.join("index.json"), serde_json::to_vec_pretty(&index)?)?;
    Ok(())
}

/// Export an image to a single oci-image tar.gz file for offline transfer.
pub fn save_image(image: &str, dest: &Path) -> Result<()> {
    let (layout, digest) = resolve_image(image)?;
    let tmp = std::env::temp_dir().join(format!("keg-save-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    export_layout(&layout, &digest, image, &tmp)?;
    let f = std::fs::File::create(dest).with_context(|| format!("create {}", dest.display()))?;
    let gz = flate2::write::GzEncoder::new(f, flate2::Compression::default());
    let mut b = tar::Builder::new(gz);
    b.append_dir_all(".", &tmp)?;
    b.into_inner()?.finish()?;
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

/// Import an image tar.gz (from `save`) into the local store; returns its tag.
pub fn load_image(src: &Path) -> Result<String> {
    let tmp = std::env::temp_dir().join(format!("keg-load-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let f = std::fs::File::open(src).with_context(|| format!("open {}", src.display()))?;
    let dec = flate2::read::GzDecoder::new(f);
    let mut ar = tar::Archive::new(dec);
    // Untrusted archive: don't carry permission bits (notably setuid/setgid) out of it.
    ar.set_preserve_permissions(false);
    ar.unpack(&tmp)?;
    let idx: serde_json::Value = serde_json::from_slice(&std::fs::read(tmp.join("index.json"))?)?;
    let reference = idx["manifests"][0]["annotations"]["org.opencontainers.image.ref.name"]
        .as_str()
        .unwrap_or("imported:latest")
        .to_string();
    store::add(&reference, &tmp)?;
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(reference)
}

/// If `bytes` is a manifest index/list, follow it to a concrete manifest
/// (arch match, else the first); otherwise return it unchanged.
fn resolve_manifest(
    c: &registry::Client,
    bytes: Vec<u8>,
    media_type: String,
) -> Result<(Vec<u8>, String)> {
    if !(media_type.contains("index") || media_type.contains("manifest.list")) {
        return Ok((bytes, media_type));
    }
    let idx: serde_json::Value = serde_json::from_slice(&bytes)?;
    let manifests = idx["manifests"].as_array().context("empty index")?;
    let want = if std::env::consts::ARCH == "aarch64" {
        "arm64"
    } else {
        "amd64"
    };
    let pick = manifests
        .iter()
        .find(|m| m["platform"]["architecture"].as_str() == Some(want))
        .or_else(|| manifests.first())
        .context("index has no manifests")?;
    let digest = pick["digest"]
        .as_str()
        .context("manifest entry has no digest")?;
    let (b, ct) = c.get_manifest(digest)?;
    Ok((b, ct))
}

/// Pull an image from a registry into the oci-layout at `layout`.
pub fn pull(reference: &str, layout: &Path) -> Result<()> {
    let r = registry::parse_reference(reference);
    let mut c = registry::Client::new(&r, creds_from_env());
    c.authenticate(&format!("repository:{}:pull", r.repository))?;
    let (mbytes, mtype) = c.get_manifest(&r.tag)?;
    let (mbytes, mtype) = resolve_manifest(&c, mbytes, mtype)?;
    let manifest: serde_json::Value = serde_json::from_slice(&mbytes)?;

    let cfg_digest = manifest["config"]["digest"]
        .as_str()
        .context("no config digest")?;
    let cfg = c.get_blob(cfg_digest)?;
    image::write_blob(layout, &cfg)?;
    for layer in manifest["layers"].as_array().context("no layers")? {
        let d = layer["digest"].as_str().context("layer digest")?;
        image::write_blob(layout, &c.get_blob(d)?)?;
    }
    let (mdigest, msize) = image::write_blob(layout, &mbytes)?;
    std::fs::write(
        layout.join("oci-layout"),
        r#"{"imageLayoutVersion":"1.0.0"}"#,
    )?;
    let index = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": image::MT_INDEX,
        "manifests": [ {
            "mediaType": if mtype.is_empty() { image::MT_MANIFEST.into() } else { mtype },
            "digest": mdigest, "size": msize,
            "annotations": { "org.opencontainers.image.ref.name": reference },
        } ],
    });
    std::fs::write(
        layout.join("index.json"),
        serde_json::to_vec_pretty(&index)?,
    )?;
    Ok(())
}

/// Resolve `image` (a stored tag or a local oci-layout dir) to (layout, manifest).
pub fn resolve_image(image: &str) -> Result<(PathBuf, String)> {
    let p = Path::new(image);
    if p.join("index.json").exists() {
        let idx: serde_json::Value = serde_json::from_slice(&std::fs::read(p.join("index.json"))?)?;
        let d = idx["manifests"][0]["digest"]
            .as_str()
            .context("layout index has no manifest")?
            .to_string();
        Ok((p.to_path_buf(), d))
    } else if let Some(d) = store::find(image) {
        Ok((store::root(), d))
    } else {
        anyhow::bail!("no such image '{image}' (not a stored tag or oci-layout dir)")
    }
}

/// Push a stored tag or oci-layout to a registry.
pub fn push(image: &str, reference: &str) -> Result<()> {
    let (layout, mdigest) = resolve_image(image)?;
    let r = registry::parse_reference(reference);
    let mut c = registry::Client::new(&r, creds_from_env());
    c.authenticate(&format!("repository:{}:pull,push", r.repository))?;

    let mbytes = image::read_blob(&layout, &mdigest)?;
    let manifest: serde_json::Value = serde_json::from_slice(&mbytes)?;
    let cfg_d = manifest["config"]["digest"]
        .as_str()
        .context("no config digest")?;
    c.push_blob_file(cfg_d, &image::blob_path(&layout, cfg_d))?;
    for layer in manifest["layers"].as_array().context("no layers")? {
        let d = layer["digest"].as_str().context("layer digest")?;
        c.push_blob_file(d, &image::blob_path(&layout, d))?;
    }
    let mt = manifest["mediaType"].as_str().unwrap_or(image::MT_MANIFEST);
    c.put_manifest(&r.tag, mt, &mbytes)?;
    println!("pushed {reference}\n  manifest {mdigest}");
    Ok(())
}

pub fn human(bytes: u64) -> String {
    const U: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let (mut v, mut i) = (bytes as f64, 0);
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", U[i])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A local oci-layout carries its own manifest digest in `index.json`; `resolve_digest`
    /// must report *that* digest (not consult the registry), so unpacking a local layout is
    /// deterministic and offline. This is the branch that runs before any network call.
    #[test]
    fn resolve_digest_reads_a_local_oci_layouts_recorded_digest() {
        let layout = std::env::temp_dir().join(format!("keg-layout-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&layout);
        std::fs::create_dir_all(&layout).unwrap();
        let want = format!("sha256:{}", "c".repeat(64));
        std::fs::write(
            layout.join("oci-layout"),
            r#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            layout.join("index.json"),
            serde_json::json!({ "manifests": [ { "digest": want } ] }).to_string(),
        )
        .unwrap();

        assert_eq!(
            resolve_digest(layout.to_str().unwrap()).as_deref(),
            Some(want.as_str()),
            "a local layout must resolve to its recorded digest, no registry involved"
        );

        let _ = std::fs::remove_dir_all(&layout);
    }

    /// A per-sandbox identity is only enforceable if it actually reaches the runtime: the
    /// orchestrator's uid/gid have to land in the policy dsbx applies, or the sandbox runs
    /// as root and every firewall rule keyed on that uid silently matches nothing.
    #[test]
    fn a_per_sandbox_uid_and_shared_gid_reach_the_policy() {
        let bundle = std::env::temp_dir().join(format!("keg-ids-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&bundle);
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::write(bundle.join("policy.toml"), "command = \"/bin/true\"\n").unwrap();
        let policy = expand_policy(&bundle, std::path::Path::new("/tmp/cache")).unwrap();
        apply_opts(
            &policy,
            &RunOpts {
                uid: Some(21007),
                gid: Some(SANDBOX_GID),
                ..Default::default()
            },
        )
        .unwrap();
        let text = std::fs::read_to_string(&policy).unwrap();
        assert!(text.contains("uid = 21007"), "uid must reach dsbx: {text}");
        assert!(
            text.contains(&format!("gid = {SANDBOX_GID}")),
            "the shared gid must too, or a shared asset cache is unwritable: {text}"
        );
        let _ = std::fs::remove_dir_all(&bundle);
    }

    #[test]
    fn expand_and_override_policy() {
        let bundle = std::env::temp_dir().join(format!("keg-rt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&bundle);
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::write(
            bundle.join("policy.toml"),
            "command = \"${BUNDLE}/run\"\nargs = []\nenv = [\"A=1\"]\n[isolation]\nallow_network = false\n",
        )
        .unwrap();
        let cache = std::path::Path::new("/tmp/cache");
        let policy = expand_policy(&bundle, cache).unwrap();
        let opts = RunOpts {
            env: vec!["B=2".into()],
            mounts: vec!["/data".into()],
            command: vec!["/bin/echo".into(), "hi".into()],
            network: true,
            ..Default::default()
        };
        apply_opts(&policy, &opts).unwrap();
        let text = std::fs::read_to_string(&policy).unwrap();
        assert!(text.contains(&format!("{}/run", bundle.display())) || text.contains("/bin/echo"));
        assert!(text.contains("/bin/echo"));
        assert!(text.contains("B=2") && text.contains("A=1"));
        assert!(text.contains("/data"));
        assert!(text.contains("allow_network = true"));
        let _ = std::fs::remove_dir_all(&bundle);
    }
}
