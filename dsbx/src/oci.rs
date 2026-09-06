// SPDX-License-Identifier: MIT

//! Best-effort OCI runtime-spec import (the portable subset macOS can honor).
//!
//! We map the *portable* subset of an OCI `config.json` onto our native policy —
//! process args/cwd/env, rlimits, and the cgroup memory/cpu resources — and warn
//! about the Linux-only fields we ignore (namespaces, cgroupsPath, seccomp,
//! devices, mounts, capabilities, rootfs). dsbx is not an OCI runtime; this just
//! lets you reuse an existing bundle without hand-writing a policy.

use crate::policy::{Isolation, Limits, Policy};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::path::Path;

#[derive(Deserialize)]
struct OciConfig {
    process: Option<Process>,
    linux: Option<Linux>,
}

#[derive(Deserialize)]
struct Process {
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: Vec<String>,
    #[serde(default)]
    rlimits: Vec<Rlimit>,
    #[serde(default)]
    user: Option<User>,
}

#[derive(Deserialize)]
struct User {
    uid: Option<u32>,
    gid: Option<u32>,
}

#[derive(Deserialize)]
struct Rlimit {
    r#type: String,
    soft: u64,
}

#[derive(Deserialize)]
struct Linux {
    resources: Option<Resources>,
}

#[derive(Deserialize)]
struct Resources {
    memory: Option<Memory>,
    cpu: Option<Cpu>,
    pids: Option<Pids>,
}

#[derive(Deserialize)]
struct Pids {
    limit: Option<i64>,
}

#[derive(Deserialize)]
struct Memory {
    limit: Option<i64>,
}

#[derive(Deserialize)]
struct Cpu {
    quota: Option<i64>,
    period: Option<u64>,
}

/// Load a policy from an OCI bundle directory (expects `<dir>/config.json`).
pub fn load_bundle(dir: &Path) -> Result<Policy> {
    load_config(&dir.join("config.json"))
}

/// Load a policy from an OCI `config.json` file.
pub fn load_config(path: &Path) -> Result<Policy> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading OCI config {}", path.display()))?;
    // Typed view for the subset we map, raw view to detect ignored fields.
    let cfg: OciConfig = serde_json::from_str(&text).context("parsing OCI config.json")?;
    let raw: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
    warn_ignored(&raw);
    to_policy(cfg)
}

fn to_policy(cfg: OciConfig) -> Result<Policy> {
    let proc = cfg.process.context("OCI config has no `process`")?;
    if proc.args.is_empty() {
        bail!("OCI config `process.args` is empty");
    }
    let command = proc.args[0].clone();
    let args = proc.args[1..].to_vec();

    let mut limits = Limits::default();
    for rl in &proc.rlimits {
        match rl.r#type.as_str() {
            "RLIMIT_CPU" => limits.cpu_seconds = Some(rl.soft),
            "RLIMIT_NOFILE" => limits.max_open_files = Some(rl.soft),
            "RLIMIT_STACK" => limits.max_stack_bytes = Some(rl.soft),
            "RLIMIT_NPROC" => limits.max_processes = Some(rl.soft),
            "RLIMIT_FSIZE" => limits.max_file_bytes = Some(rl.soft),
            other => eprintln!("[dsbx] oci: ignoring unsupported rlimit {other}"),
        }
    }

    if let Some(res) = cfg.linux.and_then(|l| l.resources) {
        if let Some(lim) = res.memory.and_then(|m| m.limit) {
            if lim > 0 {
                limits.memory_bytes = Some(lim as u64);
            }
        }
        if let Some(cpu) = res.cpu {
            if let (Some(q), Some(p)) = (cpu.quota, cpu.period) {
                if q > 0 && p > 0 {
                    // quota/period is fraction of one core; we cap at one core.
                    let pct = ((q as u128 * 100) / p as u128) as u32;
                    limits.cpu_percent = Some(pct.clamp(1, 100));
                    if pct > 100 {
                        eprintln!("[dsbx] oci: cpu quota>1 core ({pct}%) capped to 100%");
                    }
                }
            }
        }
        if let Some(lim) = res.pids.and_then(|p| p.limit) {
            if lim > 0 {
                limits.max_processes = Some(lim as u64);
            }
        }
    }

    // process.user -> uid/gid drop (requires running dsbx as root).
    let mut isolation = Isolation::default();
    if let Some(user) = &proc.user {
        isolation.uid = user.uid;
        isolation.gid = user.gid;
    }

    Ok(Policy {
        command,
        args,
        cwd: proc
            .cwd
            .filter(|c| !c.is_empty() && c != "/")
            .map(Into::into),
        env: proc.env,
        isolation,
        limits,
        restart: None,
    })
}

/// Warn about notable OCI fields we don't (and on macOS can't) honor.
fn warn_ignored(raw: &serde_json::Value) {
    let warn = |present: bool, what: &str| {
        if present {
            eprintln!("[dsbx] oci: ignoring `{what}` (no macOS equivalent)");
        }
    };
    warn(
        !raw["root"].is_null(),
        "root/rootfs (runs against the host fs)",
    );
    warn(!raw["mounts"].is_null(), "mounts");
    warn(!raw["linux"]["namespaces"].is_null(), "linux.namespaces");
    warn(!raw["linux"]["seccomp"].is_null(), "linux.seccomp");
    warn(!raw["linux"]["devices"].is_null(), "linux.devices");
    warn(!raw["linux"]["cgroupsPath"].is_null(), "linux.cgroupsPath");
    warn(
        !raw["process"]["capabilities"].is_null(),
        "process.capabilities",
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_portable_subset() {
        let cfg: OciConfig = serde_json::from_str(
            r#"{
              "process": {
                "cwd": "/work",
                "args": ["/bin/echo", "hi"],
                "env": ["FOO=bar"],
                "rlimits": [{"type":"RLIMIT_NOFILE","soft":128,"hard":128}]
              },
              "root": {"path": "rootfs"},
              "linux": {"resources": {"memory": {"limit": 1048576}, "cpu": {"quota": 50000, "period": 100000}}}
            }"#,
        )
        .unwrap();
        let p = to_policy(cfg).unwrap();
        assert_eq!(p.command, "/bin/echo");
        assert_eq!(p.args, vec!["hi"]);
        assert_eq!(p.cwd.unwrap().to_str().unwrap(), "/work");
        assert_eq!(p.env, vec!["FOO=bar"]);
        assert_eq!(p.limits.max_open_files, Some(128));
        assert_eq!(p.limits.memory_bytes, Some(1048576));
        assert_eq!(p.limits.cpu_percent, Some(50)); // 50000/100000 = 50%
    }

    #[test]
    fn empty_args_is_error() {
        let cfg: OciConfig = serde_json::from_str(r#"{"process":{"args":[]}}"#).unwrap();
        assert!(to_policy(cfg).is_err());
    }

    #[test]
    fn no_process_is_error() {
        let cfg: OciConfig = serde_json::from_str(r#"{"linux":{}}"#).unwrap();
        assert!(to_policy(cfg).is_err());
    }

    #[test]
    fn cpu_over_one_core_is_capped() {
        let cfg: OciConfig = serde_json::from_str(
            r#"{"process":{"args":["/bin/true"]},
                "linux":{"resources":{"cpu":{"quota":200000,"period":100000}}}}"#,
        )
        .unwrap();
        // 200000/100000 = 200% -> capped to 100.
        assert_eq!(to_policy(cfg).unwrap().limits.cpu_percent, Some(100));
    }

    #[test]
    fn load_config_from_file_roundtrips() {
        let tmp = std::env::temp_dir().join(format!("dsbx-import-{}.json", std::process::id()));
        std::fs::write(&tmp, r#"{"process":{"args":["/bin/echo","hi"]}}"#).unwrap();
        let pol = load_config(&tmp).unwrap();
        assert_eq!(pol.command, "/bin/echo");
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn maps_user_pids_and_extra_rlimits() {
        let cfg: OciConfig = serde_json::from_str(
            r#"{"process":{"args":["x"],
                  "user":{"uid":501,"gid":20},
                  "rlimits":[{"type":"RLIMIT_NPROC","soft":64,"hard":64},
                             {"type":"RLIMIT_FSIZE","soft":1048576,"hard":1048576}]},
                "linux":{"resources":{"pids":{"limit":128}}}}"#,
        )
        .unwrap();
        let p = to_policy(cfg).unwrap();
        assert_eq!(p.isolation.uid, Some(501));
        assert_eq!(p.isolation.gid, Some(20));
        assert_eq!(p.limits.max_file_bytes, Some(1048576));
        // linux.resources.pids overrides RLIMIT_NPROC (applied after).
        assert_eq!(p.limits.max_processes, Some(128));
    }

    #[test]
    fn rlimits_map_to_limits() {
        let cfg: OciConfig = serde_json::from_str(
            r#"{"process":{"args":["x"],"rlimits":[
                {"type":"RLIMIT_CPU","soft":5,"hard":5},
                {"type":"RLIMIT_STACK","soft":8192,"hard":8192},
                {"type":"RLIMIT_AS","soft":1,"hard":1}]}}"#,
        )
        .unwrap();
        let l = to_policy(cfg).unwrap().limits;
        assert_eq!(l.cpu_seconds, Some(5));
        assert_eq!(l.max_stack_bytes, Some(8192));
        // RLIMIT_AS is unsupported -> ignored, not an error.
    }
}
