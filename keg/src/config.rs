// SPDX-License-Identifier: MIT

//! User defaults at `~/.keg/config.toml` (next to the store). Keeps the CLI
//! terse: a default registry for short push/pull targets, default build args,
//! and per-registry settings.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Default, Serialize, Deserialize)]
pub struct Config {
    /// Default registry prefix for short push targets, e.g. "ghcr.io/me".
    #[serde(default, alias = "registry")]
    pub default_registry: Option<String>,
    /// Default build args (overridable by `--build-arg`).
    #[serde(default)]
    pub build_args: BTreeMap<String, String>,
    /// Per-registry settings, keyed by `host[:port]`; a key without a port matches any port.
    #[serde(default)]
    pub registries: BTreeMap<String, RegistryConfig>,
}

/// Settings for one registry.
#[derive(Default, Serialize, Deserialize)]
pub struct RegistryConfig {
    /// Served over plain HTTP (no TLS).
    #[serde(default)]
    pub insecure: bool,
}

impl Config {
    /// Mark `registry` (`host[:port]`) as plain HTTP.
    pub fn set_insecure(&mut self, registry: &str) {
        self.registries
            .entry(registry.to_string())
            .or_default()
            .insecure = true;
    }
}

/// Renders the settings as `keg config` lists them.
impl std::fmt::Display for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(
            f,
            "default_registry = {}",
            self.default_registry.as_deref().unwrap_or("(unset)")
        )?;
        for (host, r) in &self.registries {
            writeln!(f, "registries.\"{host}\".insecure = {}", r.insecure)?;
        }
        for (k, v) in &self.build_args {
            writeln!(f, "build_arg {k} = {v}")?;
        }
        Ok(())
    }
}

/// Whether `registry` (`host[:port]`) is configured as plain HTTP.
pub fn is_insecure(registry: &str) -> bool {
    let cfg = load();
    let host = registry.split(':').next().unwrap_or(registry);
    cfg.registries
        .get(registry)
        .or_else(|| cfg.registries.get(host))
        .is_some_and(|r| r.insecure)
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
