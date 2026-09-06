// SPDX-License-Identifier: MIT

//! The client config — how `fleet` knows which cluster to talk to and how to prove who
//! it is, without exporting environment variables by hand.
//!
//! `~/.fleet/config.toml` holds the server address, the bearer token, and the path to the
//! cluster CA (fetched during `fleet config fetch`). Precedence is
//! **environment > config file**, so `FLEET_SERVER` / `FLEET_TOKEN` / `FLEET_CA` still win
//! for one-off overrides and for the launchd services, which set them explicitly.
//!
//! Getting one is a single call against the apiserver — no SSH, no copying files around:
//!
//! ```text
//! fleet config fetch --server https://alpha.local:7070 --token flt_admin_<fp>_<secret>
//! ```
//!
//! and the same command re-run is also the recovery path if the file is lost.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The on-disk client config (`~/.fleet/config.toml`).
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
pub struct Config {
    /// Control-plane address, e.g. `https://alpha.local:7070`.
    pub server: String,
    /// Bearer token (`flt_admin_…`). Secret — the file is written 0600.
    pub token: String,
    /// Path to the cluster CA PEM, verified against the token's fingerprint on fetch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca: Option<PathBuf>,
    /// OIDC issuer remembered by `fleet login`, so a bare re-login needs no flags.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_issuer: Option<String>,
    /// OIDC client id remembered by `fleet login` (a public client — no secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_client_id: Option<String>,
}

/// `~/.fleet` (honours `$FLEET_HOME` for tests and for running several clusters).
pub fn home() -> PathBuf {
    std::env::var_os("FLEET_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let h = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
            PathBuf::from(h).join(".fleet")
        })
}

pub fn path() -> PathBuf {
    home().join("config.toml")
}

pub fn ca_path() -> PathBuf {
    home().join("ca.pem")
}

impl Config {
    pub fn load_from(p: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", p.display()))
    }

    /// Load `~/.fleet/config.toml` if present.
    pub fn load() -> Option<Self> {
        Self::load_from(&path()).ok()
    }

    /// Write to `p` with 0600 permissions — it holds a bearer token.
    pub fn save_to(&self, p: &Path) -> Result<()> {
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(p, toml::to_string_pretty(self)?)
            .with_context(|| format!("writing {}", p.display()))?;
        secure(p)
    }

    pub fn save(&self) -> Result<()> {
        self.save_to(&path())
    }

    /// Export this config into the process environment, without clobbering variables the
    /// user already set (environment wins over the file).
    pub fn apply_to_env(&self) {
        let set = |k: &str, v: &str| {
            if std::env::var_os(k).is_none() && !v.is_empty() {
                std::env::set_var(k, v);
            }
        };
        set("FLEET_SERVER", &self.server);
        set("FLEET_TOKEN", &self.token);
        if let Some(ca) = &self.ca {
            set("FLEET_CA", &ca.to_string_lossy());
        }
    }
}

/// chmod 0600 — this file holds a bearer token.
fn secure(p: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("securing {}", p.display()))
}

/// Load `~/.fleet/config.toml` (if any) into the environment. Call once at startup, before
/// building any client: it makes `fleet get …` work with no exported variables, while
/// anything already in the environment still takes precedence.
pub fn load_into_env() {
    if let Some(c) = Config::load() {
        c.apply_to_env();
    }
}

/// Fetch a cluster's CA over an **unverified** connection and prove it is genuine.
///
/// This is the trust bootstrap, and the order matters: we send no credentials, fetch the
/// (public) CA, and only accept it if it matches the fingerprint inside `token`. A MITM
/// can answer this call, but cannot produce a CA matching the pin — so we abort before a
/// secret is ever exposed. Returns the verified CA PEM and the address the cluster
/// advertises for itself.
pub fn fetch_ca(server: &str, token: &fleet_server::token::Token) -> Result<(String, String)> {
    let url = format!("{}/bootstrap", server.trim_end_matches('/'));
    let info: fleet_server::bootstrap::BootstrapInfo = fleet_api::client::bootstrap_agent()
        .get(&url)
        .call()
        .with_context(|| format!("fetching {url}"))?
        .into_json()
        .context("parsing /bootstrap response")?;
    // The pin check. Everything downstream depends on this line.
    token
        .verify_ca(&info.ca_pem)
        .context("the control plane presented a CA this token does not pin")?;
    Ok((info.ca_pem, info.server))
}

/// `fleet config fetch --server <url> --token <token>` — join a cluster from scratch, or
/// recover a lost config. Verifies the CA against the token's fingerprint, writes the CA
/// to `~/.fleet/ca.pem` and the config to `~/.fleet/config.toml` (0600).
pub fn fetch(server: &str, token_str: &str) -> Result<Config> {
    let token = fleet_server::token::Token::parse(token_str)?;
    let (ca_pem, advertised) = fetch_ca(server, &token)?;

    let ca = ca_path();
    if let Some(d) = ca.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(&ca, &ca_pem).with_context(|| format!("writing {}", ca.display()))?;

    // Prefer the address the cluster advertises (it matches the cert's SANs); fall back to
    // what the user typed if the cluster doesn't state one.
    let cfg = Config {
        server: if advertised.is_empty() {
            server.trim_end_matches('/').to_string()
        } else {
            advertised
        },
        token: token_str.trim().to_string(),
        ca: Some(ca),
        ..Default::default()
    };
    cfg.save()?;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_home() -> PathBuf {
        let d = std::env::temp_dir().join(format!("fleet-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn round_trips_and_is_written_0600() {
        use std::os::unix::fs::PermissionsExt;
        let p = tmp_home().join("config.toml");
        let c = Config {
            server: "https://alpha.local:7070".into(),
            token: "flt_admin_abc_def".into(),
            ca: Some(PathBuf::from("/x/ca.pem")),
            ..Default::default()
        };
        c.save_to(&p).unwrap();
        assert_eq!(Config::load_from(&p).unwrap(), c, "round-trips");
        // It holds a bearer token: owner-only, never group/world readable.
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "config must be 0600, got {mode:o}");
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn env_wins_over_config() {
        let c = Config {
            server: "https://from-file:7070".into(),
            token: "file-token".into(),
            ca: None,
            ..Default::default()
        };
        std::env::set_var("FLEET_SERVER", "https://from-env:7070");
        std::env::remove_var("FLEET_TOKEN");
        c.apply_to_env();
        // an explicit env var is an override and must survive...
        assert_eq!(
            std::env::var("FLEET_SERVER").unwrap(),
            "https://from-env:7070"
        );
        // ...while an unset one is filled from the config.
        assert_eq!(std::env::var("FLEET_TOKEN").unwrap(), "file-token");
        std::env::remove_var("FLEET_SERVER");
        std::env::remove_var("FLEET_TOKEN");
    }
}
