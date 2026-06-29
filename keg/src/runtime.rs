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

/// Persistent on-host weights cache, shared across runs (kept out of the image).
pub fn model_cache() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".cache").join("dsbx-models")
}

/// Pre-fetch model weights into the persistent cache using the bundle's own
/// python (network ON) — only if missing, so subsequent runs stay offline.
pub fn ensure_weights(bundle: &Path, model: &str, cache: &Path) -> Result<()> {
    let dir = cache
        .join("hub")
        .join(format!("models--{}", model.replace('/', "--")));
    let cached = dir
        .join("snapshots")
        .read_dir()
        .map(|mut e| e.next().is_some())
        .unwrap_or(false);
    if cached {
        println!("weights cached: {model}");
        return Ok(());
    }
    println!("pre-fetching weights for {model} (network)…");
    let py = bundle.join("env").join("bin").join("python3");
    let status = std::process::Command::new(&py)
        .env("HF_HOME", cache)
        .arg("-c")
        .arg(format!(
            "from huggingface_hub import snapshot_download; snapshot_download('{model}')"
        ))
        .status()
        .with_context(|| format!("running bundled python {}", py.display()))?;
    if !status.success() {
        anyhow::bail!("weight pre-fetch failed for {model}");
    }
    Ok(())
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

/// Per-run overrides applied on top of the image's policy (docker-run-style).
#[derive(Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct RunOpts {
    pub env: Vec<String>,     // KEY=VAL, appended/override
    pub mounts: Vec<String>,  // host paths -> allow_write (bind-ish)
    pub command: Vec<String>, // override command + args
    pub memory: Option<u64>,  // bytes
    pub cpus: Option<u32>,    // percent of one core
    pub network: bool,        // force allow_network
    pub gpu: bool,            // force allow_gpu
}

/// Rewrite an expanded policy.toml in place with the run overrides.
pub fn apply_opts(policy: &Path, o: &RunOpts) -> Result<()> {
    if o.command.is_empty()
        && o.env.is_empty()
        && o.mounts.is_empty()
        && o.memory.is_none()
        && o.cpus.is_none()
        && !o.network
        && !o.gpu
    {
        return Ok(());
    }
    let mut doc: toml::Table = toml::from_str(&std::fs::read_to_string(policy)?)?;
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
    let iso = doc
        .entry("isolation".to_string())
        .or_insert_with(|| toml::Value::Table(Default::default()));
    if let Some(t) = iso.as_table_mut() {
        if o.network {
            t.insert("allow_network".into(), true.into());
        }
        if o.gpu {
            t.insert("allow_gpu".into(), true.into());
        }
        if !o.mounts.is_empty() {
            let mut w: Vec<toml::Value> = t
                .get("allow_write")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            w.extend(o.mounts.iter().map(|m| toml::Value::from(m.clone())));
            t.insert("allow_write".into(), w.into());
        }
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

/// Pre-fetch declared assets and expand the policy; returns the expanded policy
/// path (None for a bundle-mode image with no policy.toml). Applies `opts`.
pub fn prepare_policy(bundle: &Path, opts: &RunOpts) -> Result<Option<PathBuf>> {
    if !bundle.join("policy.toml").exists() {
        return Ok(None);
    }
    let cache = model_cache();
    if let Ok(bytes) = std::fs::read(bundle.join("dsbx-image.json")) {
        if let Ok(meta) = serde_json::from_slice::<serde_json::Value>(&bytes) {
            if let Some(model) = meta["model"].as_str() {
                std::fs::create_dir_all(&cache)?;
                ensure_weights(bundle, model, &cache)?;
            }
        }
    }
    let policy = expand_policy(bundle, &cache)?;
    apply_opts(&policy, opts)?;
    Ok(Some(policy))
}

/// Build the dsbx args (after `run`) for a prepared bundle: `-p <policy>` or `-b <bundle>`.
fn run_args(bundle: &Path, policy: &Option<PathBuf>) -> Vec<std::ffi::OsString> {
    match policy {
        Some(p) => vec!["-p".into(), p.clone().into_os_string()],
        None => vec!["-b".into(), bundle.as_os_str().to_owned()],
    }
}

/// Run an unpacked bundle foreground with dsbx (pre-fetch + expansion + overrides).
pub fn run_bundle(bundle: &Path, opts: &RunOpts) -> Result<()> {
    let dsbx = locate_dsbx();
    let policy = prepare_policy(bundle, opts)?;
    let status = std::process::Command::new(&dsbx)
        .arg("run")
        .args(run_args(bundle, &policy))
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
        .args(run_args(bundle, &policy))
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

/// Unpack an image (stored tag, local oci-layout, or registry ref) into `bundle`.
pub fn unpack_image(image: &str, bundle: &Path) -> Result<()> {
    let local = Path::new(image);
    if local.join("oci-layout").exists() {
        image::load(local, bundle)?;
    } else if let Some(digest) = store::find(image) {
        image::load_manifest(&store::root(), &digest, bundle)?;
    } else {
        let layout = bundle.with_extension("layout");
        pull(image, &layout)?;
        let _ = store::add(image, &layout);
        image::load(&layout, bundle)?;
        let _ = std::fs::remove_dir_all(&layout);
    }
    Ok(())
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

fn auth_path() -> PathBuf {
    store::root()
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("/tmp/.keg"))
        .join("auth.json")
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
    tar::Archive::new(dec).unpack(&tmp)?;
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
