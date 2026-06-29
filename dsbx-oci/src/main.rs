//! dsbx-oci — pure-Rust OCI image tooling for dsbx bundles (build/load; push/pull
//! to come). A docker-like wrapper: package a dsbx bundle as an OCI image, move
//! it via a registry, and run it sandboxed with dsbx. No shell-out.

mod image;
mod registry;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "dsbx-oci", about = "OCI image tooling for dsbx bundles")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Build an OCI image (oci-layout) from a bundle dir (must contain config.json).
    Build {
        bundle: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(short, long, default_value = "dsbx-bundle:latest")]
        tag: String,
    },
    /// Unpack an OCI image (oci-layout) back into a bundle dir.
    Load {
        layout: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Pull an image from a registry into an oci-layout (creds via
    /// $DSBX_OCI_USER / $DSBX_OCI_PASS for private repos).
    Pull {
        reference: String,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Push a local oci-layout to a registry (creds via $DSBX_OCI_USER /
    /// $DSBX_OCI_PASS).
    Push { layout: PathBuf, reference: String },
    /// Pull an image, unpack it, and run it sandboxed with dsbx — the one-command
    /// docker-like path. Uses the bundle's policy.toml (full isolation) if present,
    /// else its OCI config.json.
    Run { reference: String },
}

/// Find the dsbx binary: $DSBX_BIN, then next to this executable, then PATH.
fn locate_dsbx() -> PathBuf {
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
fn model_cache() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".cache").join("dsbx-models")
}

/// A self-contained bundle ships its own `env/` (standalone python) + image
/// metadata; weights are fetched at run time, not baked in.
fn is_selfcontained(bundle: &std::path::Path) -> bool {
    bundle.join("dsbx-image.json").exists() && bundle.join("env").exists()
}

/// Pre-fetch model weights into the persistent cache using the bundle's own
/// python (network ON) — only if missing, so subsequent runs stay offline.
fn ensure_weights(bundle: &std::path::Path, model: &str, cache: &std::path::Path) -> Result<()> {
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
fn expand_policy(bundle: &std::path::Path, cache: &std::path::Path) -> Result<PathBuf> {
    let src = std::fs::read_to_string(bundle.join("policy.toml"))?;
    let out = src
        .replace("${BUNDLE}", &bundle.to_string_lossy())
        .replace("${MODEL_CACHE}", &cache.to_string_lossy());
    let path = bundle.join(".policy.expanded.toml");
    std::fs::write(&path, out)?;
    Ok(path)
}

/// Run an unpacked bundle with dsbx (self-contained = pre-fetch + path expansion).
fn run_bundle(bundle: &std::path::Path) -> Result<()> {
    let dsbx = locate_dsbx();
    let mut cmd = std::process::Command::new(&dsbx);
    if bundle.join("policy.toml").exists() {
        if is_selfcontained(bundle) {
            let meta: serde_json::Value =
                serde_json::from_slice(&std::fs::read(bundle.join("dsbx-image.json"))?)?;
            let model = meta["model"]
                .as_str()
                .context("dsbx-image.json missing model")?;
            let cache = model_cache();
            std::fs::create_dir_all(&cache)?;
            ensure_weights(bundle, model, &cache)?;
            let policy = expand_policy(bundle, &cache)?;
            cmd.arg("run").arg("-p").arg(policy);
        } else {
            cmd.arg("run").arg("-p").arg(bundle.join("policy.toml"));
        }
    } else {
        cmd.arg("run").arg("-b").arg(bundle);
    }
    let status = cmd
        .status()
        .with_context(|| format!("running {}", dsbx.display()))?;
    if !status.success() {
        anyhow::bail!("dsbx exited with {status}");
    }
    Ok(())
}

fn run_image(reference: &str) -> Result<()> {
    let tmp = std::env::temp_dir().join(format!("dsbx-oci-run-{}", std::process::id()));
    let bundle = tmp.join("bundle");
    let _ = std::fs::remove_dir_all(&tmp);

    // Allow running a local oci-layout directory directly (no registry round-trip).
    let local = std::path::Path::new(reference);
    if local.join("oci-layout").exists() {
        image::load(local, &bundle)?;
    } else {
        let layout = tmp.join("layout");
        pull(reference, &layout)?;
        image::load(&layout, &bundle)?;
    }
    let r = run_bundle(&bundle);
    let _ = std::fs::remove_dir_all(&tmp);
    r
}

fn creds_from_env() -> Option<(String, String)> {
    match (
        std::env::var("DSBX_OCI_USER"),
        std::env::var("DSBX_OCI_PASS"),
    ) {
        (Ok(u), Ok(p)) => Some((u, p)),
        _ => None,
    }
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

fn pull(reference: &str, layout: &std::path::Path) -> Result<()> {
    let r = registry::parse_reference(reference);
    let mut c = registry::Client::new(&r, creds_from_env());
    c.authenticate(&format!("repository:{}:pull", r.repository))?;
    let (mbytes, mtype) = c.get_manifest(&r.tag)?;
    let (mbytes, mtype) = resolve_manifest(&c, mbytes, mtype)?;
    let manifest: serde_json::Value = serde_json::from_slice(&mbytes)?;

    // config + layer blobs
    let cfg_digest = manifest["config"]["digest"]
        .as_str()
        .context("no config digest")?;
    let cfg = c.get_blob(cfg_digest)?;
    image::write_blob(layout, &cfg)?;
    for layer in manifest["layers"].as_array().context("no layers")? {
        let d = layer["digest"].as_str().context("layer digest")?;
        image::write_blob(layout, &c.get_blob(d)?)?;
    }
    // manifest blob + oci-layout + index.json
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
    println!(
        "pulled {reference}\n  manifest {mdigest}\n  layout   {}",
        layout.display()
    );
    Ok(())
}

fn push(layout: &std::path::Path, reference: &str) -> Result<()> {
    let r = registry::parse_reference(reference);
    let mut c = registry::Client::new(&r, creds_from_env());
    c.authenticate(&format!("repository:{}:pull,push", r.repository))?;

    let index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(layout.join("index.json"))?)?;
    let mdigest = index["manifests"][0]["digest"]
        .as_str()
        .context("no manifest in index")?;
    let mbytes = image::read_blob(layout, mdigest)?;
    let manifest: serde_json::Value = serde_json::from_slice(&mbytes)?;

    // Blobs must exist before the manifest that references them.
    let cfg_d = manifest["config"]["digest"]
        .as_str()
        .context("no config digest")?;
    c.push_blob(cfg_d, &image::read_blob(layout, cfg_d)?)?;
    for layer in manifest["layers"].as_array().context("no layers")? {
        let d = layer["digest"].as_str().context("layer digest")?;
        c.push_blob(d, &image::read_blob(layout, d)?)?;
    }
    let mt = manifest["mediaType"].as_str().unwrap_or(image::MT_MANIFEST);
    c.put_manifest(&r.tag, mt, &mbytes)?;
    println!("pushed {reference}\n  manifest {mdigest}");
    Ok(())
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Build {
            bundle,
            output,
            tag,
        } => {
            let digest = image::build(&bundle, &output, &tag)?;
            println!(
                "built {tag}\n  manifest {digest}\n  layout   {}",
                output.display()
            );
        }
        Cmd::Load { layout, output } => {
            image::load(&layout, &output)?;
            println!("loaded bundle into {}", output.display());
        }
        Cmd::Pull { reference, output } => pull(&reference, &output)?,
        Cmd::Push { layout, reference } => push(&layout, &reference)?,
        Cmd::Run { reference } => run_image(&reference)?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_policy_substitutes_placeholders() {
        let bundle = std::env::temp_dir().join(format!("dsbx-oci-exp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&bundle);
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::write(
            bundle.join("policy.toml"),
            "command = \"${BUNDLE}/env/bin/python3\"\nenv = [\"HF_HOME=${MODEL_CACHE}\"]\n",
        )
        .unwrap();
        let cache = std::path::Path::new("/tmp/cache");
        let out = expand_policy(&bundle, cache).unwrap();
        let text = std::fs::read_to_string(out).unwrap();
        assert!(text.contains(&format!(
            "command = \"{}/env/bin/python3\"",
            bundle.display()
        )));
        assert!(text.contains("HF_HOME=/tmp/cache"));
        assert!(!text.contains("${"));
        let _ = std::fs::remove_dir_all(&bundle);
    }
}
