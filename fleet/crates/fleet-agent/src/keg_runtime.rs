//! The real node runtime: implements [`Runtime`] over `keg::instance` (which runs
//! sandboxes via dsbx). Each App replica `<app>-<i>` maps to one keg instance.
//! keg's calls are synchronous (they spawn dsbx), so they run on the blocking pool
//! to keep the reconcile loop's async runtime responsive.

use crate::{Running, Runtime, SandboxSpec};
use async_trait::async_trait;
use keg::runtime::RunOpts;

/// Runs App replicas as keg-managed dsbx sandboxes on this node.
pub struct KegRuntime;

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

/// Is the sandbox's process actually alive? Reads dsbx's own state file (no subprocess);
/// a missing file or an `exited`/`stopped` status counts as not alive.
fn is_alive(name: &str) -> bool {
    let path = dsbx_state_root().join(name).join("state.json");
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v.get("status").and_then(|s| s.as_str()).map(str::to_string))
        .is_some_and(|s| matches!(s.as_str(), "running" | "created" | "paused"))
}

#[async_trait]
impl Runtime for KegRuntime {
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
                    Some(Running {
                        app: app_of(&i.name)?,
                        name: i.name,
                        image: i.image,
                        ready: true,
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
                uid: s.uid,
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
    use super::app_of;

    #[test]
    fn parses_app_from_replica_name() {
        assert_eq!(app_of("web-0").as_deref(), Some("web"));
        assert_eq!(app_of("my-api-12").as_deref(), Some("my-api"));
        assert_eq!(app_of("noindex"), None);
        assert_eq!(app_of("trailing-"), None);
    }
}
