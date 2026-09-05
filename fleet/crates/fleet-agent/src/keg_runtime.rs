//! The real node runtime: implements [`Runtime`] over `keg::instance` (which runs
//! sandboxes via dsbx). Each App replica `<app>-<i>` maps to one keg instance.
//! keg's calls are synchronous (they spawn dsbx), so they run on the blocking pool
//! to keep the reconcile loop's async runtime responsive.

use crate::usage::{Sampler, SandboxUsage, Target};
use crate::{Running, Runtime, SandboxSpec};
use async_trait::async_trait;
use keg::runtime::RunOpts;
use std::collections::BTreeMap;

/// Runs App replicas as keg-managed dsbx sandboxes on this node.
#[derive(Default)]
pub struct KegRuntime {
    /// Holds the previous CPU counters so a rate can be reported. Lives as long as the
    /// runtime; its size is bounded by the sandboxes on this node.
    sampler: Sampler,
}

/// Recover the owning App from an instance name `"<app>-<replica>"`. Instances not
/// matching the fleet naming convention are ignored (not fleet-managed).
fn app_of(name: &str) -> Option<String> {
    let (app, rep) = name.rsplit_once('-')?;
    if !app.is_empty() && !rep.is_empty() && rep.chars().all(|c| c.is_ascii_digit()) {
        Some(app.to_string())
    } else {
        None
    }
}

/// Where dsbx writes per-sandbox state (`<root>/<name>/state.json`).
fn dsbx_state_root() -> std::path::PathBuf {
    std::env::var("DSBX_ROOT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| {
            std::path::PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()))
                .join(".dsbx")
        })
}

/// The pid dsbx recorded for a sandbox — which is also its process-GROUP id, since dsbx
/// puts the child in its own group. Read straight from the state file, like `is_alive`:
/// a `dsbx stats` subprocess per sandbox per heartbeat would storm the node at any real
/// scale, which is the whole reason `dsbx::sys` is reachable as a library.
fn sandbox_pgid_at(root: &std::path::Path, name: &str) -> Option<i32> {
    let text = std::fs::read_to_string(root.join(name).join("state.json")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let pid = v.get("pid").and_then(|p| p.as_i64()).unwrap_or(0);
    (pid > 0).then_some(pid as i32)
}

/// Is the sandbox actually alive? Reads dsbx's own state file (no subprocess).
fn is_alive(name: &str) -> bool {
    is_alive_at(&dsbx_state_root(), name)
}

/// Liveness for the sandbox `name` whose state lives under `root` — split out so it's
/// testable without touching the process-wide `DSBX_ROOT`.
///
/// The `status` string alone cannot be trusted: on a hard crash or node reboot the
/// supervisor dies before it can rewrite `"running"` -> `"exited"`, so a dead sandbox's
/// file still says `"running"`. If we believed it, reconcile would count that replica as
/// live and never recreate it — the workload would stay down after a reboot.
///
/// So we also confirm the **supervisor** is really there. The supervisor is the process
/// that keeps a sandbox alive (it restarts a crashed child) and is reparented to launchd,
/// so it survives a `fleet-agent` restart but *not* a reboot — exactly the signal that
/// distinguishes "agent bounced, sandbox fine" from "node rebooted, sandbox gone". We
/// check its pid directly (`kill(pid, 0)`), the same reconciliation `dsbx state` does via
/// `State::effective_status`, without spawning a `dsbx state` per sandbox.
fn is_alive_at(root: &std::path::Path, name: &str) -> bool {
    let Ok(text) = std::fs::read_to_string(root.join(name).join("state.json")) else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    let status = v.get("status").and_then(|s| s.as_str()).unwrap_or("");
    if !matches!(status, "running" | "created" | "paused") {
        return false;
    }
    let supervisor_pid = v
        .get("supervisor_pid")
        .and_then(|p| p.as_i64())
        .unwrap_or(0);
    supervisor_pid > 0 && unsafe { libc::kill(supervisor_pid as libc::pid_t, 0) == 0 }
}

#[async_trait]
impl Runtime for KegRuntime {
    async fn listen_assignments(&self) -> BTreeMap<String, crate::listenport::Assignment> {
        tokio::task::spawn_blocking(|| {
            keg::instance::list()
                .into_iter()
                .filter(|i| app_of(&i.name).is_some() && i.opts.listen_self)
                .map(|i| {
                    (
                        i.name,
                        crate::listenport::Assignment {
                            moved: i
                                .opts
                                .listen_ports
                                .unwrap_or_default()
                                .into_iter()
                                .collect(),
                        },
                    )
                })
                .collect()
        })
        .await
        .unwrap_or_default()
    }

    async fn usage(&self) -> BTreeMap<String, SandboxUsage> {
        let root = dsbx_state_root();
        let targets: Vec<Target> = keg::instance::list()
            .into_iter()
            .filter(|i| app_of(&i.name).is_some())
            .filter_map(|i| sandbox_pgid_at(&root, &i.name).map(|pid| Target { name: i.name, pid }))
            .collect();
        if targets.is_empty() {
            return BTreeMap::new();
        }
        // Blocking: walking the process table is a syscall per pid in each group.
        let sampler = &self.sampler;
        tokio::task::block_in_place(|| sampler.sample(&targets))
    }

    async fn list(&self) -> Vec<Running> {
        // Only report sandboxes that are actually ALIVE, so the reconcile recreates any
        // whose process has died/gone (crash, host reboot, `dsbx delete`). Liveness comes
        // from reading each sandbox's dsbx state file directly — a cheap file read, not a
        // `dsbx state` subprocess per instance (which would storm dsbx at scale). An
        // exited/missing sandbox is simply omitted -> desired-but-absent -> recreated.
        tokio::task::spawn_blocking(|| {
            keg::instance::list()
                .into_iter()
                .filter(|i| is_alive(&i.name))
                .filter_map(|i| {
                    let app = app_of(&i.name)?;
                    // The IP the sandbox is actually bound to, so the agent can re-adopt it
                    // after a restart instead of renumbering (see SandboxIp::seed).
                    let ip = i
                        .opts
                        .env
                        .iter()
                        .find_map(|e| e.strip_prefix("DSBX_BIND_IP=").map(String::from));
                    // The spec fingerprint it was created with, so reconcile can tell when the
                    // App's spec changed and roll this replica (see SandboxSpec::config_hash).
                    let spec_hash = i
                        .opts
                        .env
                        .iter()
                        .find_map(|e| e.strip_prefix("FLEET_SPEC_HASH=").map(String::from));
                    Some(Running {
                        app,
                        name: i.name,
                        image: i.image,
                        ready: true,
                        ip,
                        spec_hash,
                    })
                })
                .collect()
        })
        .await
        .unwrap_or_default()
    }

    async fn start(&self, spec: &SandboxSpec) -> anyhow::Result<()> {
        let s = spec.clone();
        tracing::info!(name = %s.name, image = %s.image, "starting sandbox");
        let r = tokio::task::spawn_blocking(move || {
            let opts = RunOpts {
                env: s.env.clone(),
                mounts: s.mounts.clone(),
                mounts_ro: s.mounts_ro.clone(),
                uid: s.uid,
                gid: s.gid,
                gpu: s.gpu,
                memory: s.memory,
                cpus: s.cpus,
                listen_ports: s.listen_ports.clone(),
                listen_self: s.listen_self,
                ..Default::default()
            };
            // start() only runs for a replica that isn't already alive. Restart in place from
            // the persistent bundle — no re-unpack — when it was materialized from the digest the
            // image ref resolves to *now*. That avoids re-doing a large image's multi-second
            // unpack on every crash-restart (and the risk of racing the exec against a
            // still-unpacking tree), while staying correct: `resolve_digest` re-checks the
            // registry (falling back to the last-pulled digest when offline), so a re-pushed tag
            // is re-pulled and an unchanged one reused. Anything else — no record, changed
            // image/digest, or an incomplete/pre-digest bundle — falls through to remove + create.
            match keg::instance::get(&s.name) {
                Some(inst)
                    if inst.image == s.image
                        && !inst.digest.is_empty()
                        && keg::instance::bundle_complete(&inst.bundle)
                        && keg::runtime::resolve_digest(&s.image).as_deref()
                            == Some(inst.digest.as_str()) =>
                {
                    keg::instance::restart_with(&s.name, &opts)
                }
                // Missing/incomplete bundle, changed digest, changed image, or a pre-digest
                // record -> clean (re-)create, which pulls the current digest.
                Some(_) => {
                    let _ = keg::instance::remove(&s.name, true);
                    keg::instance::create(&s.name, &s.image, &opts).map(|_| ())
                }
                None => keg::instance::create(&s.name, &s.image, &opts).map(|_| ()),
            }
        })
        .await?;
        match &r {
            Ok(()) => tracing::info!("sandbox started"),
            Err(e) => tracing::warn!("start failed: {e:#}"),
        }
        r
    }

    async fn prune(&self, keep: &std::collections::BTreeSet<String>) -> anyhow::Result<()> {
        // Remove every fleet-managed sandbox (alive OR dead — we look at all records, not
        // just the liveness-filtered list) that is no longer desired here, so crashed /
        // deleted-App records don't pile up.
        let keep = keep.clone();
        tokio::task::spawn_blocking(move || {
            for i in keg::instance::list() {
                if app_of(&i.name).is_some() && !keep.contains(&i.name) {
                    let _ = keg::instance::remove(&i.name, true);
                }
            }
        })
        .await?;
        Ok(())
    }

    async fn stop(&self, name: &str) -> anyhow::Result<()> {
        let n = name.to_string();
        tokio::task::spawn_blocking(move || keg::instance::remove(&n, true)).await?
    }
}

#[cfg(test)]
mod tests {
    use super::{app_of, is_alive_at};

    #[test]
    fn parses_app_from_replica_name() {
        assert_eq!(app_of("web-0").as_deref(), Some("web"));
        assert_eq!(app_of("my-api-12").as_deref(), Some("my-api"));
        assert_eq!(app_of("noindex"), None);
        assert_eq!(app_of("trailing-"), None);
    }

    /// Write a `state.json` for `name` under `root`, mimicking dsbx.
    fn write_state(root: &std::path::Path, name: &str, status: &str, supervisor_pid: i64) {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("state.json"),
            serde_json::json!({
                "id": name,
                "status": status,
                "pid": supervisor_pid + 1,
                "supervisor_pid": supervisor_pid,
            })
            .to_string(),
        )
        .unwrap();
    }

    /// Liveness must come from the supervisor actually running, not the stored status
    /// string — otherwise a sandbox left "running" by a hard reboot reads as alive forever
    /// and reconcile never recreates it.
    #[test]
    fn liveness_requires_the_supervisor_to_actually_be_running() {
        let root = std::env::temp_dir().join(format!("kegrt-{}", uuid::Uuid::new_v4()));
        // Our own pid is definitely alive; a huge pid definitely isn't.
        let alive_pid = std::process::id() as i64;
        let dead_pid = i32::MAX as i64;

        // A live supervisor + a live-ish status: alive. (The agent-restart / running case.)
        write_state(&root, "app-0", "running", alive_pid);
        assert!(
            is_alive_at(&root, "app-0"),
            "running + live supervisor is alive"
        );

        // THE REBOOT CASE: the file still says "running" but the supervisor is gone. This is
        // exactly the stale record a crash/reboot leaves behind — it must read as dead so
        // reconcile recreates the replica.
        write_state(&root, "app-1", "running", dead_pid);
        assert!(
            !is_alive_at(&root, "app-1"),
            "a 'running' record whose supervisor is gone must read as dead"
        );

        // created / paused with a live supervisor are alive; an exited one never is.
        write_state(&root, "app-2", "created", alive_pid);
        assert!(is_alive_at(&root, "app-2"));
        write_state(&root, "app-3", "paused", alive_pid);
        assert!(is_alive_at(&root, "app-3"));
        write_state(&root, "app-4", "exited", alive_pid);
        assert!(
            !is_alive_at(&root, "app-4"),
            "an exited sandbox is not alive"
        );

        // No state file at all (never created / pruned) is not alive.
        assert!(!is_alive_at(&root, "nonexistent"));

        let _ = std::fs::remove_dir_all(&root);
    }
}
