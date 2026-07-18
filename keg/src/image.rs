//! Pure-Rust OCI image build + load (local `oci-layout`), no shell-out.
//!
//! An "image" packages a dsbx bundle (a dir containing the OCI runtime
//! `config.json` dsbx consumes, plus any launcher/assets) as a single tar+gzip
//! layer, with an OCI image config + manifest, written to an `oci-layout` dir.
//! `load` reverses it: unpack the layer back into a bundle dir for `dsbx run -b`.

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub const MT_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const MT_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
pub const MT_LAYER: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
pub const MT_INDEX: &str = "application/vnd.oci.image.index.v1+json";

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex(&h.finalize())
}

/// OCI uses "arm64"/"amd64"; Rust uses "aarch64"/"x86_64".
fn oci_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => other,
    }
}

fn blobs_dir(layout: &Path) -> PathBuf {
    layout.join("blobs").join("sha256")
}

/// Write `data` as a content-addressed blob; return ("sha256:<hex>", size).
pub fn write_blob(layout: &Path, data: &[u8]) -> Result<(String, u64)> {
    let h = sha256_hex(data);
    std::fs::create_dir_all(blobs_dir(layout))?;
    std::fs::write(blobs_dir(layout).join(&h), data)?;
    Ok((format!("sha256:{h}"), data.len() as u64))
}

pub fn read_blob(layout: &Path, digest: &str) -> Result<Vec<u8>> {
    let h = digest
        .strip_prefix("sha256:")
        .context("digest not sha256:")?;
    std::fs::read(blobs_dir(layout).join(h)).with_context(|| format!("reading blob {digest}"))
}

/// On-disk path of a content-addressed blob (for streaming uploads).
pub fn blob_path(layout: &Path, digest: &str) -> PathBuf {
    blobs_dir(layout).join(digest.strip_prefix("sha256:").unwrap_or(digest))
}

/// tar (uncompressed) + gzip the contents of `dir`. Returns (tar_bytes, gz_bytes).
/// Uses fast compression — build speed matters more than a few % on disk here.
fn tar_gz_dir(dir: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut tar_buf = Vec::new();
    {
        let mut b = tar::Builder::new(&mut tar_buf);
        b.append_dir_all(".", dir)
            .with_context(|| format!("tarring {}", dir.display()))?;
        b.finish()?;
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&tar_buf)?;
    let gz_buf = gz.finish()?;
    Ok((tar_buf, gz_buf))
}

/// A layer reference (for stacking a child image on a base).
#[derive(Clone)]
pub struct LayerDesc {
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    pub diff_id: String,
}

/// Read a base image's layers (digest + size + diff_id) for layered builds.
pub fn base_layers(layout: &Path, manifest_digest: &str) -> Result<Vec<LayerDesc>> {
    let manifest: serde_json::Value = serde_json::from_slice(&read_blob(layout, manifest_digest)?)?;
    let cfg_d = manifest["config"]["digest"]
        .as_str()
        .context("base config digest")?;
    let config: serde_json::Value = serde_json::from_slice(&read_blob(layout, cfg_d)?)?;
    let diff_ids = config["rootfs"]["diff_ids"].as_array();
    let mut out = Vec::new();
    for (i, l) in manifest["layers"]
        .as_array()
        .context("base layers")?
        .iter()
        .enumerate()
    {
        out.push(LayerDesc {
            media_type: l["mediaType"].as_str().unwrap_or(MT_LAYER).to_string(),
            digest: l["digest"]
                .as_str()
                .context("base layer digest")?
                .to_string(),
            size: l["size"].as_u64().unwrap_or(0),
            diff_id: diff_ids
                .and_then(|a| a.get(i))
                .and_then(|d| d.as_str())
                .unwrap_or("")
                .to_string(),
        });
    }
    Ok(out)
}

/// Build an OCI image from `bundle` into `layout`, tagged `reference`. Returns
/// the manifest digest. (Single-layer image.)
pub fn build(bundle: &Path, layout: &Path, reference: &str) -> Result<String> {
    build_layered(bundle, layout, reference, &[])
}

/// Build an image whose lower layers are `base` (already copied into `layout`) and
/// whose top layer is `bundle`'s contents — so a shared base is stored/pushed once.
pub fn build_layered(
    bundle: &Path,
    layout: &Path,
    reference: &str,
    base: &[LayerDesc],
) -> Result<String> {
    if !bundle.join("config.json").exists() {
        bail!("bundle {} has no config.json", bundle.display());
    }

    let (tar_bytes, gz_bytes) = tar_gz_dir(bundle)?;
    let top_diff = format!("sha256:{}", sha256_hex(&tar_bytes));
    let (top_digest, top_size) = write_blob(layout, &gz_bytes)?;

    let mut layers = Vec::new();
    let mut diff_ids = Vec::new();
    for b in base {
        layers.push(serde_json::json!({
            "mediaType": b.media_type, "digest": b.digest, "size": b.size }));
        diff_ids.push(serde_json::Value::from(b.diff_id.clone()));
    }
    layers.push(serde_json::json!({
        "mediaType": MT_LAYER, "digest": top_digest, "size": top_size }));
    diff_ids.push(serde_json::Value::from(top_diff));

    let config = serde_json::json!({
        "created": "1970-01-01T00:00:00Z",
        "architecture": oci_arch(),
        "os": "darwin",
        "config": { "Labels": { "org.dsbx.kind": "dsbx-bundle" } },
        "rootfs": { "type": "layers", "diff_ids": diff_ids },
    });
    let (config_digest, config_size) = write_blob(layout, &serde_json::to_vec(&config)?)?;

    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": MT_MANIFEST,
        "config": { "mediaType": MT_CONFIG, "digest": config_digest, "size": config_size },
        "layers": layers,
        "annotations": { "org.opencontainers.image.ref.name": reference },
    });
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let (manifest_digest, manifest_size) = write_blob(layout, &manifest_bytes)?;

    std::fs::write(
        layout.join("oci-layout"),
        r#"{"imageLayoutVersion":"1.0.0"}"#,
    )?;
    let index = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": MT_INDEX,
        "manifests": [ {
            "mediaType": MT_MANIFEST,
            "digest": manifest_digest,
            "size": manifest_size,
            "annotations": { "org.opencontainers.image.ref.name": reference },
        } ],
    });
    std::fs::write(
        layout.join("index.json"),
        serde_json::to_vec_pretty(&index)?,
    )?;
    Ok(manifest_digest)
}

/// Read the first manifest's layers from an oci-layout and unpack them into `out`.
pub fn load(layout: &Path, out: &Path) -> Result<()> {
    let index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(layout.join("index.json"))?)
            .context("parsing index.json")?;
    let manifest_digest = index["manifests"][0]["digest"]
        .as_str()
        .context("index has no manifest")?;
    load_manifest(layout, manifest_digest, out)
}

/// Unpack a specific manifest's layers (by digest) from a layout into `out`.
/// Lets a multi-image store hold many manifests and unpack the chosen one.
pub fn load_manifest(layout: &Path, manifest_digest: &str, out: &Path) -> Result<()> {
    let manifest: serde_json::Value =
        serde_json::from_slice(&read_blob(layout, manifest_digest)?).context("parsing manifest")?;

    std::fs::create_dir_all(out)?;
    for layer in manifest["layers"]
        .as_array()
        .context("manifest has no layers")?
    {
        let digest = layer["digest"].as_str().context("layer missing digest")?;
        let gz = read_blob(layout, digest)?;
        if format!("sha256:{}", sha256_hex(&gz)) != digest {
            bail!("layer digest mismatch for {digest}");
        }
        let dec = flate2::read::GzDecoder::new(&gz[..]);
        let mut ar = tar::Archive::new(dec);
        // Image layers are untrusted. Do NOT preserve permissions from the archive: a
        // malicious layer could otherwise carry a setuid-root binary that becomes exploitable
        // the moment this unpacks while running as root. This is the tar crate's default, but
        // stating it makes the safety an explicit invariant rather than an inherited default.
        ar.set_preserve_permissions(false);
        ar.unpack(out)
            .with_context(|| format!("unpacking layer {digest}"))?;
    }
    Ok(())
}

/// Extract a single file (by bundle-relative path, e.g. "policy.toml") from an
/// image's layers without unpacking the whole thing — for cheap `inspect`.
pub fn extract_file(layout: &Path, manifest_digest: &str, wanted: &str) -> Result<Option<Vec<u8>>> {
    let manifest: serde_json::Value = serde_json::from_slice(&read_blob(layout, manifest_digest)?)?;
    for layer in manifest["layers"].as_array().into_iter().flatten() {
        let d = layer["digest"].as_str().context("layer digest")?;
        let gz = read_blob(layout, d)?;
        let dec = flate2::read::GzDecoder::new(&gz[..]);
        let mut ar = tar::Archive::new(dec);
        for entry in ar.entries()? {
            let mut e = entry?;
            let path = e
                .path()?
                .to_string_lossy()
                .trim_start_matches("./")
                .to_string();
            if path == wanted {
                let mut buf = Vec::new();
                e.read_to_end(&mut buf)?;
                return Ok(Some(buf));
            }
        }
    }
    Ok(None)
}

/// Read a bundle file's **effective** contents across all layers — the topmost layer
/// wins, matching how the image unpacks at run time. Used to inherit a `FROM` base's
/// real runtime config (its `policy.toml`), even when the base is itself layered.
pub fn read_effective_file(
    layout: &Path,
    manifest_digest: &str,
    wanted: &str,
) -> Result<Option<Vec<u8>>> {
    let manifest: serde_json::Value = serde_json::from_slice(&read_blob(layout, manifest_digest)?)?;
    let mut found = None;
    for layer in manifest["layers"].as_array().into_iter().flatten() {
        let d = layer["digest"].as_str().context("layer digest")?;
        let gz = read_blob(layout, d)?;
        let dec = flate2::read::GzDecoder::new(&gz[..]);
        let mut ar = tar::Archive::new(dec);
        for entry in ar.entries()? {
            let mut e = entry?;
            let path = e
                .path()?
                .to_string_lossy()
                .trim_start_matches("./")
                .to_string();
            if path == wanted {
                let mut buf = Vec::new();
                e.read_to_end(&mut buf)?;
                found = Some(buf); // keep going: a higher layer may override
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layered_build_shares_base_layer() {
        let tmp = std::env::temp_dir().join(format!("keg-layered-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        // base
        let base_bundle = tmp.join("base");
        std::fs::create_dir_all(&base_bundle).unwrap();
        std::fs::write(base_bundle.join("config.json"), "{}").unwrap();
        std::fs::write(base_bundle.join("env.txt"), "ENV").unwrap();
        let base_layout = tmp.join("baselayout");
        let base_digest = build(&base_bundle, &base_layout, "base:1").unwrap();
        let descs = base_layers(&base_layout, &base_digest).unwrap();
        assert_eq!(descs.len(), 1);

        // child layered on base
        let child_bundle = tmp.join("child");
        std::fs::create_dir_all(&child_bundle).unwrap();
        std::fs::write(child_bundle.join("config.json"), "{}").unwrap();
        std::fs::write(child_bundle.join("top.txt"), "TOP").unwrap();
        let layout = tmp.join("layout");
        // base blob must be present in the child layout
        write_blob(&layout, &read_blob(&base_layout, &descs[0].digest).unwrap()).unwrap();
        let cdigest = build_layered(&child_bundle, &layout, "child:1", &descs).unwrap();

        // manifest has 2 layers, first == base layer
        let man: serde_json::Value =
            serde_json::from_slice(&read_blob(&layout, &cdigest).unwrap()).unwrap();
        let ls = man["layers"].as_array().unwrap();
        assert_eq!(ls.len(), 2);
        assert_eq!(ls[0]["digest"].as_str().unwrap(), descs[0].digest);

        // unpack reconstructs BOTH base + top files
        let out = tmp.join("out");
        load_manifest(&layout, &cdigest, &out).unwrap();
        assert_eq!(std::fs::read_to_string(out.join("env.txt")).unwrap(), "ENV");
        assert_eq!(std::fs::read_to_string(out.join("top.txt")).unwrap(), "TOP");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn setuid_bit_in_a_layer_is_not_applied_on_unpack() {
        // Image layers are untrusted. A malicious layer carrying a setuid-root binary must
        // not extract as setuid — or unpacking as root would plant an exploitable file. This
        // pins the invariant regardless of the tar crate's default (a future
        // `set_preserve_permissions(true)` on this path would fail here).
        use std::os::unix::fs::PermissionsExt;
        let tmp = std::env::temp_dir().join(format!("keg-suid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let bundle = tmp.join("bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::write(bundle.join("config.json"), "{}").unwrap();
        let evil = bundle.join("rootshell");
        std::fs::write(&evil, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&evil, std::fs::Permissions::from_mode(0o4755)).unwrap();
        assert_ne!(
            std::fs::metadata(&evil).unwrap().permissions().mode() & 0o4000,
            0,
            "precondition: the source file really is setuid"
        );

        let layout = tmp.join("layout");
        let digest = build(&bundle, &layout, "evil:1").unwrap();
        let out = tmp.join("out");
        load_manifest(&layout, &digest, &out).unwrap();

        let mode = std::fs::metadata(out.join("rootshell"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o6000,
            0,
            "setuid/setgid must not survive unpack, got mode {mode:o}"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn extract_file_reads_one_entry() {
        let tmp = std::env::temp_dir().join(format!("keg-extract-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let bundle = tmp.join("bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::write(bundle.join("config.json"), "{}").unwrap();
        std::fs::write(bundle.join("policy.toml"), "command = \"/bin/echo\"\n").unwrap();
        let layout = tmp.join("layout");
        let digest = build(&bundle, &layout, "x:1").unwrap();
        let got = extract_file(&layout, &digest, "policy.toml")
            .unwrap()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&got), "command = \"/bin/echo\"\n");
        assert!(extract_file(&layout, &digest, "nope.txt")
            .unwrap()
            .is_none());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn build_then_load_roundtrips() {
        let tmp = std::env::temp_dir().join(format!("keg-test-{}", std::process::id()));
        let bundle = tmp.join("bundle");
        let layout = tmp.join("layout");
        let out = tmp.join("out");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::write(
            bundle.join("config.json"),
            r#"{"process":{"args":["/bin/echo"]}}"#,
        )
        .unwrap();
        std::fs::write(bundle.join("launcher.sh"), "echo hi\n").unwrap();

        let digest = build(&bundle, &layout, "test:latest").unwrap();
        assert!(digest.starts_with("sha256:"));
        assert!(layout.join("oci-layout").exists());
        assert!(layout.join("index.json").exists());

        load(&layout, &out).unwrap();
        assert_eq!(
            std::fs::read_to_string(out.join("config.json")).unwrap(),
            r#"{"process":{"args":["/bin/echo"]}}"#
        );
        assert_eq!(
            std::fs::read_to_string(out.join("launcher.sh")).unwrap(),
            "echo hi\n"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
