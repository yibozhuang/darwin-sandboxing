//! Named container instances — a running sandbox created from a keg image.
//!
//! Records live under `~/.keg/containers/<name>.json` with a persistent unpacked
//! bundle; lifecycle ops (`ps`/`logs`/`stop`/`exec`/`stats`/`rm`/`restart`)
//! delegate to dsbx using the instance name as the dsbx sandbox id. This is the
//! abstraction a compose-style manager would orchestrate.

use crate::runtime::{self, RunOpts};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone)]
pub struct Instance {
    pub name: String,
    pub image: String,
    pub bundle: PathBuf,
    pub created: u64,
    #[serde(default)]
    pub opts: RunOpts,
}

fn home() -> PathBuf {
    crate::store::root()
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("/tmp/.keg"))
}

fn containers_dir() -> PathBuf {
    home().join("containers")
}

fn record_path(name: &str) -> PathBuf {
    containers_dir().join(format!("{name}.json"))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn get(name: &str) -> Option<Instance> {
    serde_json::from_slice(&std::fs::read(record_path(name)).ok()?).ok()
}

pub fn list() -> Vec<Instance> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(containers_dir()) {
        for e in entries.flatten() {
            if e.path().extension().and_then(|s| s.to_str()) == Some("json") {
                if let Ok(b) = std::fs::read(e.path()) {
                    if let Ok(i) = serde_json::from_slice::<Instance>(&b) {
                        out.push(i);
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Create + start a detached instance named `name` from `image`.
pub fn create(name: &str, image: &str, opts: &RunOpts) -> Result<Instance> {
    if get(name).is_some() {
        bail!("a container named '{name}' already exists (keg rm {name} first)");
    }
    let dir = containers_dir().join(name);
    let bundle = dir.join("bundle");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    runtime::unpack_image(image, &bundle)?;
    runtime::run_detached(&bundle, name, opts)?;
    let inst = Instance {
        name: name.to_string(),
        image: image.to_string(),
        bundle,
        created: now(),
        opts: opts.clone(),
    };
    std::fs::write(record_path(name), serde_json::to_vec_pretty(&inst)?)?;
    Ok(inst)
}

/// Live (status, pid) for an instance, via `dsbx state <id> --json`.
pub fn status(name: &str) -> (String, String) {
    let out = std::process::Command::new(runtime::locate_dsbx())
        .arg("state")
        .arg(name)
        .arg("--json")
        .output();
    if let Ok(o) = out {
        if o.status.success() {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&o.stdout) {
                let st = v["status"].as_str().unwrap_or("?").to_string();
                let pid = v["pid"]
                    .as_i64()
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".into());
                return (st, pid);
            }
        }
    }
    ("unknown".into(), "-".into())
}

/// Forward a dsbx subcommand to an instance's id: `dsbx <sub> <id> <rest…>`.
pub fn forward(name: &str, sub: &str, rest: &[String]) -> Result<()> {
    let inst = get(name).with_context(|| format!("no such container: {name}"))?;
    let st = std::process::Command::new(runtime::locate_dsbx())
        .arg(sub)
        .arg(&inst.name)
        .args(rest)
        .status()?;
    if !st.success() {
        bail!("dsbx {sub} failed for {name}");
    }
    Ok(())
}

/// Stop (delete) the dsbx sandbox and restart it from the persistent bundle.
pub fn restart(name: &str) -> Result<()> {
    let inst = get(name).with_context(|| format!("no such container: {name}"))?;
    let _ = std::process::Command::new(runtime::locate_dsbx())
        .arg("delete")
        .arg(name)
        .arg("--force")
        .status();
    runtime::run_detached(&inst.bundle, name, &inst.opts)?;
    Ok(())
}

/// Remove an instance: delete its dsbx sandbox + bundle + record.
pub fn remove(name: &str, force: bool) -> Result<()> {
    get(name).with_context(|| format!("no such container: {name}"))?;
    let mut c = std::process::Command::new(runtime::locate_dsbx());
    c.arg("delete").arg(name);
    if force {
        c.arg("--force");
    }
    let _ = c.status();
    let _ = std::fs::remove_dir_all(containers_dir().join(name));
    let _ = std::fs::remove_file(record_path(name));
    Ok(())
}
