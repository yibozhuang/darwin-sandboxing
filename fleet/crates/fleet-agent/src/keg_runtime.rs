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

#[async_trait]
impl Runtime for KegRuntime {
    async fn list(&self) -> Vec<Running> {
        // Read from keg's instance registry (a dir read, no subprocess). Readiness =
        // "the instance exists" for now; real liveness (from the dsbx supervisor,
        // event-driven — never polled per-reconcile) is a later phase. Polling
        // `dsbx state` per instance here would both flap status and storm dsbx.
        tokio::task::spawn_blocking(|| {
            keg::instance::list()
                .into_iter()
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
            keg::instance::create(&s.name, &s.image, &opts).map(|_| ())
        })
        .await?;
        match &r {
            Ok(()) => tracing::info!("sandbox started"),
            Err(e) => tracing::warn!("start failed: {e:#}"),
        }
        r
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
