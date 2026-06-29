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
fn tar_gz_dir(dir: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut tar_buf = Vec::new();
    {
        let mut b = tar::Builder::new(&mut tar_buf);
        b.append_dir_all(".", dir)
            .with_context(|| format!("tarring {}", dir.display()))?;
        b.finish()?;
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar_buf)?;
    let gz_buf = gz.finish()?;
    Ok((tar_buf, gz_buf))
}

/// Build an OCI image from `bundle` into the `layout` (oci-layout) dir, tagged
/// with `reference`. Returns the manifest digest.
pub fn build(bundle: &Path, layout: &Path, reference: &str) -> Result<String> {
    if !bundle.join("config.json").exists() {
        bail!("bundle {} has no config.json", bundle.display());
    }

    let (tar_bytes, gz_bytes) = tar_gz_dir(bundle)?;
    let diff_id = format!("sha256:{}", sha256_hex(&tar_bytes));
    let (layer_digest, layer_size) = write_blob(layout, &gz_bytes)?;

    let config = serde_json::json!({
        "created": "1970-01-01T00:00:00Z",
        "architecture": oci_arch(),
        "os": "darwin",
        "config": { "Labels": { "org.dsbx.kind": "dsbx-bundle" } },
        "rootfs": { "type": "layers", "diff_ids": [diff_id] },
    });
    let (config_digest, config_size) = write_blob(layout, &serde_json::to_vec(&config)?)?;

    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": MT_MANIFEST,
        "config": { "mediaType": MT_CONFIG, "digest": config_digest, "size": config_size },
        "layers": [ { "mediaType": MT_LAYER, "digest": layer_digest, "size": layer_size } ],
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
        tar::Archive::new(dec)
            .unpack(out)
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

#[cfg(test)]
mod tests {
    use super::*;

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
