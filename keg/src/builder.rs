// SPDX-License-Identifier: MIT

//! Build a Dsbxfile into a stored image. Factored out of the CLI so both
//! `keg build` and `keg compose` (and future front-ends) share one path:
//! parse → resolve FROM → build-cache → assemble (COPY/RUN) → layered image.

use crate::{buildfile, config, image, runtime, store};
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub struct Built {
    pub tag: String,
    pub digest: String,
    pub cached: bool,
}

/// Tag for an untagged build: unique per build, so anonymous images never
/// collide in the store (name them with `keg build -t` or `keg tag`).
pub fn default_tag() -> String {
    format!("keg-{}:latest", uuid::Uuid::new_v4().simple())
}

/// Build the Dsbxfile at `file` into the local store. `arg_overrides` win over the
/// Dsbxfile's `ARG` defaults and `config` build args. The image is stored as `tag`
/// (a generated unique tag when `None`). Returns the resulting tag.
pub fn build_dsbxfile(
    file: &Path,
    output: Option<&Path>,
    tag: Option<&str>,
    arg_overrides: &BTreeMap<String, String>,
    no_sandbox_build: bool,
    no_cache: bool,
) -> Result<Built> {
    let text =
        std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    let mut args = config::load().build_args;
    for (k, v) in arg_overrides {
        args.insert(k.clone(), v.clone());
    }
    let mut spec = buildfile::parse(&text, &args)?;
    let ctx = file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let tag = tag.map(String::from).unwrap_or_else(default_tag);

    // Resolve FROM base once (digest feeds the cache key and the layered build).
    let base = match spec.from.clone() {
        Some(from) => {
            let (src, md) = runtime::resolve_image(&from)?;
            let descs =
                image::base_layers(&src, &md).with_context(|| format!("reading base {from}"))?;
            // Inherit the base's runtime config (CMD/ENV/WORKDIR/caps): a child states
            // only what differs. The base's *effective* policy.toml is the source.
            if let Some(bytes) = image::read_effective_file(&src, &md, "policy.toml")? {
                spec.inherit_base_policy(&String::from_utf8_lossy(&bytes))
                    .with_context(|| format!("inheriting config from base {from}"))?;
            }
            Some((src, descs, md))
        }
        None => None,
    };
    let base_digest = base.as_ref().map(|(_, _, d)| d.as_str()).unwrap_or("");
    let arg_key: String = args.iter().map(|(k, v)| format!("{k}={v};")).collect();
    let cache_key = image::sha256_hex(
        format!("{}{base_digest}{arg_key}", spec.build_key(&text, &ctx)).as_bytes(),
    );

    // Cache hit: re-tag the already-stored image, skipping COPY/RUN/build.
    if !no_cache {
        if let Some(dig) = runtime::build_cache_lookup(&cache_key) {
            if store::tag_digest(&tag, &dig)? {
                return Ok(Built {
                    tag,
                    digest: dig,
                    cached: true,
                });
            }
        }
    }

    // Miss: assemble (COPY/RUN) + build the layer(s).
    let staging = std::env::temp_dir().join(format!("keg-build-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&staging);
    let dsbx = runtime::locate_dsbx();
    let sandbox = if no_sandbox_build {
        None
    } else {
        Some(dsbx.as_path())
    };
    buildfile::assemble(&spec, &ctx, &staging, sandbox)?;

    let keep = output.is_some();
    let layout = output
        .map(Path::to_path_buf)
        .unwrap_or_else(|| std::env::temp_dir().join(format!("keg-out-{}", std::process::id())));
    let base_descs = if let Some((src, descs, _)) = &base {
        for d in descs {
            image::write_blob(&layout, &image::read_blob(src, &d.digest)?)?;
        }
        descs.clone()
    } else {
        Vec::new()
    };
    let digest = image::build_layered(&staging, &layout, &tag, &base_descs)?;
    store::add(&tag, &layout)?;
    runtime::build_cache_record(&cache_key, &digest);
    let _ = std::fs::remove_dir_all(&staging);
    if !keep {
        let _ = std::fs::remove_dir_all(&layout);
    }
    Ok(Built {
        tag,
        digest,
        cached: false,
    })
}
