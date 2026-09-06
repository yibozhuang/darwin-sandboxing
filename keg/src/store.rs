// SPDX-License-Identifier: MIT

//! Local image store — a single `oci-layout` under `$KEG_ROOT`
//! (default `~/.keg/store`) that holds many tagged images: shared
//! content-addressed blobs plus a multi-manifest `index.json` where each
//! descriptor is tagged via the `org.opencontainers.image.ref.name` annotation.

use crate::image;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

const REF_ANNOTATION: &str = "org.opencontainers.image.ref.name";

pub fn root() -> PathBuf {
    if let Ok(p) = std::env::var("KEG_ROOT") {
        return PathBuf::from(p);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".keg").join("store")
}

fn read_index(store: &Path) -> serde_json::Value {
    std::fs::read(store.join("index.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_else(|| {
            serde_json::json!({
                "schemaVersion": 2,
                "mediaType": image::MT_INDEX,
                "manifests": [],
            })
        })
}

fn write_index(store: &Path, idx: &serde_json::Value) -> Result<()> {
    std::fs::create_dir_all(store)?;
    std::fs::write(
        store.join("oci-layout"),
        r#"{"imageLayoutVersion":"1.0.0"}"#,
    )?;
    std::fs::write(store.join("index.json"), serde_json::to_vec_pretty(idx)?)?;
    Ok(())
}

fn ref_of(m: &serde_json::Value) -> Option<&str> {
    m["annotations"][REF_ANNOTATION].as_str()
}

/// Copy every blob from `src` (an oci-layout) into the store and add/replace the
/// manifest entry tagged `reference`.
pub fn add(reference: &str, src: &Path) -> Result<()> {
    let store = root();
    let dst_blobs = store.join("blobs").join("sha256");
    std::fs::create_dir_all(&dst_blobs)?;
    let src_blobs = src.join("blobs").join("sha256");
    if let Ok(entries) = std::fs::read_dir(&src_blobs) {
        for e in entries {
            let e = e?;
            std::fs::copy(e.path(), dst_blobs.join(e.file_name()))?;
        }
    }
    let src_idx: serde_json::Value =
        serde_json::from_slice(&std::fs::read(src.join("index.json"))?)?;
    let mut desc = src_idx["manifests"][0].clone();
    desc["annotations"] = serde_json::json!({ REF_ANNOTATION: reference });

    let mut idx = read_index(&store);
    let arr = idx["manifests"].as_array_mut().context("store index")?;
    arr.retain(|m| ref_of(m) != Some(reference));
    arr.push(desc);
    write_index(&store, &idx)
}

pub struct Img {
    pub reference: String,
    pub digest: String,
    pub size: u64,
}

fn image_size(store: &Path, manifest_digest: &str) -> u64 {
    let Ok(mb) = image::read_blob(store, manifest_digest) else {
        return 0;
    };
    let Ok(m) = serde_json::from_slice::<serde_json::Value>(&mb) else {
        return 0;
    };
    let mut total = mb.len() as u64 + m["config"]["size"].as_u64().unwrap_or(0);
    for l in m["layers"].as_array().into_iter().flatten() {
        total += l["size"].as_u64().unwrap_or(0);
    }
    total
}

pub fn list() -> Vec<Img> {
    let store = root();
    let idx = read_index(&store);
    let mut out = Vec::new();
    for m in idx["manifests"].as_array().into_iter().flatten() {
        let digest = m["digest"].as_str().unwrap_or("").to_string();
        out.push(Img {
            reference: ref_of(m).unwrap_or("<none>").to_string(),
            size: image_size(&store, &digest),
            digest,
        });
    }
    out
}

/// Resolve a stored tag to its manifest digest, if present.
pub fn find(reference: &str) -> Option<String> {
    let idx = read_index(&root());
    idx["manifests"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|m| ref_of(m) == Some(reference))
        .and_then(|m| m["digest"].as_str().map(String::from))
}

/// True if the store holds the blob for `digest` ("sha256:<hex>") — i.e. that exact manifest
/// is already materialized locally, so we can load it without pulling.
pub fn has_manifest(digest: &str) -> bool {
    has_manifest_in(&root(), digest)
}

/// True if `store` holds the blob for `digest`. Split from [`has_manifest`] so the
/// reuse-vs-repull gate is testable without a process-global `$KEG_ROOT`.
pub fn has_manifest_in(store: &Path, digest: &str) -> bool {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    !hex.is_empty() && store.join("blobs").join("sha256").join(hex).exists()
}

/// Add a new tag pointing at the same manifest as `src` (no blob copy).
pub fn tag(src: &str, newtag: &str) -> Result<bool> {
    let store = root();
    let mut idx = read_index(&store);
    let arr = idx["manifests"].as_array_mut().context("store index")?;
    let Some(mut desc) = arr.iter().find(|m| ref_of(m) == Some(src)).cloned() else {
        return Ok(false);
    };
    desc["annotations"] = serde_json::json!({ REF_ANNOTATION: newtag });
    arr.retain(|m| ref_of(m) != Some(newtag));
    arr.push(desc);
    write_index(&store, &idx)?;
    Ok(true)
}

/// Tag an existing manifest (already in the store) under `reference`. Returns
/// false if the manifest blob is no longer present (e.g. pruned).
pub fn tag_digest(reference: &str, manifest_digest: &str) -> Result<bool> {
    let store = root();
    let Ok(mbytes) = image::read_blob(&store, manifest_digest) else {
        return Ok(false);
    };
    let mut idx = read_index(&store);
    let arr = idx["manifests"].as_array_mut().context("store index")?;
    arr.retain(|m| ref_of(m) != Some(reference));
    arr.push(serde_json::json!({
        "mediaType": image::MT_MANIFEST,
        "digest": manifest_digest,
        "size": mbytes.len(),
        "annotations": { REF_ANNOTATION: reference },
    }));
    write_index(&store, &idx)?;
    Ok(true)
}

/// Garbage-collect blobs not referenced by any tagged manifest.
pub fn prune() {
    gc(&root());
}

/// Total bytes of all blobs in the store.
pub fn disk_bytes() -> u64 {
    let mut total = 0;
    if let Ok(entries) = std::fs::read_dir(root().join("blobs").join("sha256")) {
        for e in entries.flatten() {
            if let Ok(m) = e.metadata() {
                total += m.len();
            }
        }
    }
    total
}

/// Remove a tag from the store and garbage-collect now-unreferenced blobs.
pub fn remove(reference: &str) -> Result<bool> {
    let store = root();
    let mut idx = read_index(&store);
    let arr = idx["manifests"].as_array_mut().context("store index")?;
    let before = arr.len();
    arr.retain(|m| ref_of(m) != Some(reference));
    let removed = arr.len() < before;
    write_index(&store, &idx)?;
    if removed {
        gc(&store);
    }
    Ok(removed)
}

fn hex(d: &str) -> String {
    d.strip_prefix("sha256:").unwrap_or(d).to_string()
}

/// Delete blobs not reachable from any manifest still in the index.
fn gc(store: &Path) {
    let idx = read_index(store);
    let mut keep = std::collections::HashSet::new();
    for m in idx["manifests"].as_array().into_iter().flatten() {
        let md = m["digest"].as_str().unwrap_or("");
        keep.insert(hex(md));
        if let Ok(mb) = image::read_blob(store, md) {
            if let Ok(man) = serde_json::from_slice::<serde_json::Value>(&mb) {
                keep.insert(hex(man["config"]["digest"].as_str().unwrap_or("")));
                for l in man["layers"].as_array().into_iter().flatten() {
                    keep.insert(hex(l["digest"].as_str().unwrap_or("")));
                }
            }
        }
    }
    let blobs = store.join("blobs").join("sha256");
    if let Ok(entries) = std::fs::read_dir(&blobs) {
        for e in entries.flatten() {
            if !keep.contains(&e.file_name().to_string_lossy().to_string()) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reuse-vs-repull gate: a bundle may only be reused if the store already holds the
    /// *exact* digest the ref now points at. This is what makes a re-pushed tag (same tag,
    /// new content) re-pull instead of serving a stale image.
    #[test]
    fn has_manifest_in_matches_only_the_exact_blob() {
        let store = std::env::temp_dir().join(format!("keg-hasman-{}", std::process::id()));
        let hex = "a".repeat(64);
        let blob = store.join("blobs").join("sha256").join(&hex);
        std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
        std::fs::write(&blob, b"manifest bytes").unwrap();

        // Present, with and without the algorithm prefix.
        assert!(has_manifest_in(&store, &format!("sha256:{hex}")));
        assert!(has_manifest_in(&store, &hex));
        // A different digest -> not held -> caller must (re-)pull.
        assert!(!has_manifest_in(
            &store,
            &format!("sha256:{}", "b".repeat(64))
        ));
        // Degenerate inputs never claim a hit.
        assert!(!has_manifest_in(&store, ""));
        assert!(!has_manifest_in(&store, "sha256:"));

        let _ = std::fs::remove_dir_all(&store);
    }

    #[test]
    fn add_list_find_remove() {
        let tmp = std::env::temp_dir().join(format!("dsbx-store-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::env::set_var("KEG_ROOT", tmp.join("store"));

        let bundle = tmp.join("bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::write(bundle.join("config.json"), "{}").unwrap();
        let src = tmp.join("src");
        image::build(&bundle, &src, "thing:1").unwrap();

        let digest = add("thing:1", &src)
            .map(|_| find("thing:1").unwrap())
            .unwrap();
        let imgs = list();
        assert_eq!(imgs.len(), 1);
        assert_eq!(imgs[0].reference, "thing:1");
        assert!(imgs[0].size > 0);
        assert!(find("thing:1").is_some());
        assert!(find("missing:1").is_none());

        // tag (alias) + tag_digest (cache re-tag of an existing manifest)
        assert!(tag("thing:1", "thing:alias").unwrap());
        assert_eq!(find("thing:alias"), find("thing:1"));
        assert!(tag_digest("thing:cached", &digest).unwrap());
        assert_eq!(find("thing:cached").as_deref(), Some(digest.as_str()));
        assert!(
            !tag_digest("x:1", "sha256:deadbeef").unwrap(),
            "missing manifest -> false"
        );

        assert!(remove("thing:1").unwrap());
        assert!(remove("thing:alias").unwrap());
        assert!(remove("thing:cached").unwrap());
        assert!(list().is_empty());
        assert!(!remove("thing:1").unwrap());

        std::env::remove_var("KEG_ROOT");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
