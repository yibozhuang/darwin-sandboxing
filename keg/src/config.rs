//! User defaults at `~/.keg/config.toml` (next to the store). Keeps the CLI
//! terse: a default registry for short push/pull targets, and default build args.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Default, Serialize, Deserialize)]
pub struct Config {
    /// Default registry prefix for short push targets, e.g. "ghcr.io/me".
    #[serde(default)]
    pub registry: Option<String>,
    /// Default build args (overridable by `--build-arg`).
    #[serde(default)]
    pub build_args: BTreeMap<String, String>,
}

fn path() -> PathBuf {
    crate::store::root()
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("/tmp/.keg"))
        .join("config.toml")
}

pub fn load() -> Config {
    std::fs::read_to_string(path())
        .ok()
        .and_then(|s| toml::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save(c: &Config) -> Result<()> {
    let p = path();
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&p, toml::to_string_pretty(c)?)?;
    Ok(())
}

/// Expand a short image ref into a registry target using the default registry:
/// `myimg:1` + registry `ghcr.io/me` -> `ghcr.io/me/myimg:1`.
pub fn expand_target(registry: &str, image: &str) -> String {
    let (name, tag) = image.rsplit_once(':').unwrap_or((image, "latest"));
    // use only the last path segment of the local tag as the repo name
    let name = name.rsplit('/').next().unwrap_or(name);
    format!("{}/{}:{}", registry.trim_end_matches('/'), name, tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_target_forms_full_ref() {
        assert_eq!(expand_target("ghcr.io/me", "img:1"), "ghcr.io/me/img:1");
        assert_eq!(expand_target("ghcr.io/me/", "img"), "ghcr.io/me/img:latest");
        assert_eq!(expand_target("ghcr.io/me", "ns/img:2"), "ghcr.io/me/img:2");
    }
}
