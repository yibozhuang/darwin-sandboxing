// SPDX-License-Identifier: MIT

//! The volume controller. Every volume an App declares gets a `Volume` object — the
//! lifecycle record of its persistent data. **One object per (App, volume name)**, not
//! per replica (the scale model: object count scales with apps, never sandboxes); the
//! per-replica detail is one compact `status.attachments` map, like App placement. The
//! object is named via [`fleet_api::kinds::volume_object_name`] (`<app>.<volume>`),
//! which is injective in (app, volume) so two apps can't collide onto one record.
//!
//! Lifecycle:
//! - App exists            -> `Bound` (spec + attachments kept in sync; recreated if
//!   deleted by accident, so data stays covered).
//! - App deleted, `delete` -> the Volume object is deleted; the agents' level-triggered
//!   GC then reclaims the node-local dirs (see fleet-agent).
//! - App deleted, `retain` -> `Released`: the object (and the data) stays, listable,
//!   until an explicit `fleet delete volume`. Recreating the App rebinds it.
//! - Volume removed from a live App's spec -> `Released` regardless of reclaim policy
//!   (a manifest edit is easier to fat-finger than `fleet delete app`; data stays).
//! - Standalone Volume (no `spec.app`) -> `Available`, accepted but not consumable
//!   yet (roadmap: App volume refs, shared/hostpath types, volume affinity).
//!
//! The node does NOT depend on this controller to honor `retain`: the agent's on-disk
//! marker records the reclaim policy, so retained data survives even if the controller
//! is mid-failover. The Volume object is the *record* + the explicit-reclaim handle.

use fleet_api::kinds::{volume_object_name, AppSpec, VolumeSpec};
use fleet_api::{Object, Store};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub const PHASE_BOUND: &str = "Bound";
pub const PHASE_RELEASED: &str = "Released";
pub const PHASE_AVAILABLE: &str = "Available";

/// Ensure a Volume object per (App, volume name) and settle the lifecycle of the rest.
/// Returns the number of objects created/updated/deleted.
pub async fn reconcile_volumes(store: &Arc<dyn Store>) -> anyhow::Result<usize> {
    let apps = store.list("App", None).await?;
    let vols = store.list("Volume", None).await?;
    let mut changed = 0;

    // (namespace, app) -> (spec, placement) for existence + attachment lookups.
    let mut live: BTreeMap<(String, String), (AppSpec, BTreeMap<String, String>)> = BTreeMap::new();
    for app in &apps.items {
        let spec: AppSpec = serde_json::from_value(app.spec.clone()).unwrap_or_default();
        live.insert(
            (app.metadata.namespace.clone(), app.metadata.name.clone()),
            (spec, app.placement()),
        );
    }
    // Index the already-fetched Volume list by (namespace, name) so pass 1 needs no
    // per-volume store.get round-trip (reconcile fires on every App change fleet-wide).
    let by_key: BTreeMap<(String, String), &Object> = vols
        .items
        .iter()
        .map(|v| ((v.metadata.namespace.clone(), v.metadata.name.clone()), v))
        .collect();

    // Pass 1: every declared volume of a live App has a Bound Volume object whose spec
    // mirrors the mount and whose attachments mirror the App's placement.
    for ((ns, app), (spec, placement)) in &live {
        for m in &spec.volumes {
            // Only fleet-managed data gets a lifecycle record. A hostPath is someone
            // else's directory and a Config projection is derived from an object and
            // rebuilt on demand — neither has anything to bind, release or reclaim.
            if !m.source.is_managed_data() {
                continue;
            }
            let name = volume_object_name(app, &m.name);
            let want_spec = VolumeSpec {
                app: Some(app.clone()),
                volume: m.name.clone(),
                reclaim: m.source.reclaim().map(String::from),
                volume_type: Some("local".into()),
            };
            let spec_now = serde_json::to_value(&want_spec).unwrap_or_default();
            let want_status = serde_json::json!({ "phase": PHASE_BOUND, "attachments": placement });
            match by_key.get(&(ns.clone(), name.clone())) {
                Some(existing) => {
                    if existing.spec != spec_now || existing.status != want_status {
                        let mut v = (*existing).clone();
                        v.spec = spec_now;
                        v.status = want_status;
                        if store.update(v).await.is_ok() {
                            changed += 1;
                        }
                    }
                }
                None => {
                    let mut v = Object::new("Volume", &name).with_spec(&want_spec);
                    v.metadata.namespace = ns.clone();
                    v.status = want_status;
                    if store.create(v).await.is_ok() {
                        changed += 1;
                    }
                }
            }
        }
    }

    // Pass 2: settle every Volume whose backing mount is gone (App deleted, or the
    // volume removed from a live App's spec) — plus mark standalone ones Available.
    for v in &vols.items {
        let vs: VolumeSpec = serde_json::from_value(v.spec.clone()).unwrap_or_default();
        let ns = &v.metadata.namespace;
        let phase = v.status.get("phase").and_then(|p| p.as_str()).unwrap_or("");
        let Some(app) = &vs.app else {
            // Standalone: accepted, visible, not consumable yet. Settle to Available and
            // warn once (on the transition), again with the type note if it's unknown.
            if phase != PHASE_AVAILABLE {
                let mut nv = v.clone();
                nv.status = serde_json::json!({ "phase": PHASE_AVAILABLE });
                if store.update(nv).await.is_ok() {
                    changed += 1;
                }
                let unknown_type = vs.volume_type.as_deref().is_some_and(|t| t != "local");
                let msg = if unknown_type {
                    format!(
                        "volume type {:?} is not implemented (only \"local\"); the Volume is recorded but never provisioned",
                        vs.volume_type.as_deref().unwrap_or("")
                    )
                } else {
                    "standalone Volumes aren't consumable by Apps yet (roadmap); the object is recorded but no data is provisioned".to_string()
                };
                crate::events::emit(
                    store,
                    "Warning",
                    "StandaloneVolume",
                    "Volume",
                    &v.metadata.name,
                    ns,
                    &msg,
                )
                .await;
            }
            continue;
        };
        let declared = live.get(&(ns.clone(), app.clone())).map(|(spec, _)| {
            spec.volumes
                .iter()
                .filter(|m| m.source.is_managed_data())
                .map(|m| m.name.as_str())
                .collect::<BTreeSet<_>>()
        });
        match declared {
            // App exists and still declares this volume: pass 1 owns it.
            Some(names) if names.contains(vs.volume.as_str()) => {}
            // App exists but the volume was edited out of the spec: keep the data,
            // surface it as Released (conservative — a manifest edit must not destroy
            // data; `fleet delete volume` is the explicit reclaim).
            Some(_) => {
                if phase != PHASE_RELEASED {
                    changed += release(store, v, "volume removed from App spec").await;
                }
            }
            // App deleted: retain -> Released; delete -> drop the object (the agents'
            // GC reclaims the node-local dirs once neither App nor Volume covers them).
            None => {
                if vs.reclaim.as_deref() == Some("retain") {
                    if phase != PHASE_RELEASED {
                        changed += release(store, v, "App deleted").await;
                    }
                } else if store.delete("Volume", ns, &v.metadata.name).await.is_ok() {
                    changed += 1;
                    crate::events::emit(
                        store,
                        "Normal",
                        "VolumeReclaimed",
                        "Volume",
                        &v.metadata.name,
                        ns,
                        &format!(
                            "App {app} deleted; volume {} reclaimed (reclaim: delete)",
                            vs.volume
                        ),
                    )
                    .await;
                }
            }
        }
    }
    Ok(changed)
}

/// Flip a Volume to `Released` (data kept, attachments frozen as a record of where it
/// lives) and emit the transition event.
async fn release(store: &Arc<dyn Store>, v: &Object, why: &str) -> usize {
    let mut nv = v.clone();
    let attachments = v
        .status
        .get("attachments")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    nv.status = serde_json::json!({ "phase": PHASE_RELEASED, "attachments": attachments });
    if store.update(nv).await.is_err() {
        return 0;
    }
    crate::events::emit(
        store,
        "Normal",
        "VolumeReleased",
        "Volume",
        &v.metadata.name,
        &v.metadata.namespace,
        &format!(
            "{why}; data retained — `fleet delete volume {} -n {}` reclaims it",
            v.metadata.name, v.metadata.namespace
        ),
    )
    .await;
    1
}

pub async fn run(store: Arc<dyn Store>, resync: std::time::Duration) {
    use tokio_stream::StreamExt;
    let mut apps = store.watch("App");
    let mut tick = tokio::time::interval(resync);
    tracing::info!("volume controller started");
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = apps.next() => {}
        }
        if let Err(e) = reconcile_volumes(&store).await {
            tracing::warn!("volume reconcile: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_api::kinds::VolumeMount;
    use fleet_api::MemoryStore;

    fn app_with_volumes(name: &str, mounts: Vec<VolumeMount>) -> Object {
        let mut app = Object::new("App", name).with_spec(&AppSpec {
            image: format!("{name}:1"),
            replicas: 2,
            volumes: mounts,
            ..Default::default()
        });
        app.status = serde_json::json!({ "placement": {
            format!("{name}-0"): "node-a", format!("{name}-1"): "node-b" } });
        app
    }

    fn mount(name: &str, reclaim: Option<&str>) -> VolumeMount {
        VolumeMount {
            name: name.into(),
            env: None,
            source: fleet_api::kinds::VolumeSource::Managed {
                reclaim: reclaim.map(String::from),
            },
        }
    }

    #[tokio::test]
    async fn app_volume_gets_a_bound_volume_object_with_attachments() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        store
            .create(app_with_volumes("db", vec![mount("data", None)]))
            .await
            .unwrap();

        assert_eq!(reconcile_volumes(&store).await.unwrap(), 1);
        let v = store.get("Volume", "default", "db.data").await.unwrap();
        let vs: VolumeSpec = serde_json::from_value(v.spec.clone()).unwrap();
        assert_eq!(vs.app.as_deref(), Some("db"));
        assert_eq!(vs.volume, "data");
        assert_eq!(vs.volume_type.as_deref(), Some("local"));
        assert_eq!(v.status["phase"], "Bound");
        assert_eq!(v.status["attachments"]["db-0"], "node-a");
        assert_eq!(v.status["attachments"]["db-1"], "node-b");
        assert_eq!(reconcile_volumes(&store).await.unwrap(), 0, "idempotent");
    }

    /// Two distinct (app, volume) pairs that would collide under a naive `-` join
    /// (`web`+`cache-data` vs `web-cache`+`data`) must get SEPARATE Volume objects.
    #[tokio::test]
    async fn colliding_pairs_get_distinct_objects() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        store
            .create(app_with_volumes("web", vec![mount("cache-data", None)]))
            .await
            .unwrap();
        store
            .create(app_with_volumes("web-cache", vec![mount("data", None)]))
            .await
            .unwrap();
        reconcile_volumes(&store).await.unwrap();
        // distinct names: "web.cache-data" and "web-cache.data"
        let a = store
            .get("Volume", "default", "web.cache-data")
            .await
            .unwrap();
        let b = store
            .get("Volume", "default", "web-cache.data")
            .await
            .unwrap();
        assert_eq!(a.spec["app"], "web");
        assert_eq!(b.spec["app"], "web-cache");
        assert_eq!(
            reconcile_volumes(&store).await.unwrap(),
            0,
            "no write-fight"
        );
    }

    #[tokio::test]
    async fn app_deletion_reclaims_or_releases_by_policy() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        store
            .create(app_with_volumes(
                "db",
                vec![mount("data", None), mount("keep", Some("retain"))],
            ))
            .await
            .unwrap();
        reconcile_volumes(&store).await.unwrap();

        store.delete("App", "default", "db").await.unwrap();
        reconcile_volumes(&store).await.unwrap();

        // reclaim: delete (default) -> object gone; retain -> Released, data covered.
        assert!(store.get("Volume", "default", "db.data").await.is_err());
        let kept = store.get("Volume", "default", "db.keep").await.unwrap();
        assert_eq!(kept.status["phase"], "Released");
        assert_eq!(
            kept.status["attachments"]["db-0"], "node-a",
            "Released keeps the record of where the data lives"
        );
    }

    #[tokio::test]
    async fn recreating_the_app_rebinds_a_released_volume() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        store
            .create(app_with_volumes("db", vec![mount("data", Some("retain"))]))
            .await
            .unwrap();
        reconcile_volumes(&store).await.unwrap();
        store.delete("App", "default", "db").await.unwrap();
        reconcile_volumes(&store).await.unwrap();
        assert_eq!(
            store
                .get("Volume", "default", "db.data")
                .await
                .unwrap()
                .status["phase"],
            "Released"
        );

        store
            .create(app_with_volumes("db", vec![mount("data", Some("retain"))]))
            .await
            .unwrap();
        reconcile_volumes(&store).await.unwrap();
        assert_eq!(
            store
                .get("Volume", "default", "db.data")
                .await
                .unwrap()
                .status["phase"],
            "Bound",
            "delete-with-retain then recreate rebinds the data"
        );
    }

    #[tokio::test]
    async fn volume_edited_out_of_a_live_spec_is_released_not_deleted() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        store
            .create(app_with_volumes("db", vec![mount("data", None)]))
            .await
            .unwrap();
        reconcile_volumes(&store).await.unwrap();

        // Remove the volume from the (still-live) App's spec.
        let mut app = store.get("App", "default", "db").await.unwrap();
        app.spec = serde_json::to_value(AppSpec {
            image: "db:1".into(),
            replicas: 2,
            ..Default::default()
        })
        .unwrap();
        store.update(app).await.unwrap();
        reconcile_volumes(&store).await.unwrap();

        let v = store.get("Volume", "default", "db.data").await.unwrap();
        assert_eq!(
            v.status["phase"], "Released",
            "a manifest edit never deletes data, even with reclaim: delete"
        );
    }

    #[tokio::test]
    async fn standalone_volume_is_marked_available_and_left_alone() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        store
            .create(Object::new("Volume", "models").with_spec(&VolumeSpec {
                app: None,
                volume: "models".into(),
                reclaim: None,
                volume_type: Some("local".into()),
            }))
            .await
            .unwrap();

        assert_eq!(reconcile_volumes(&store).await.unwrap(), 1);
        let v = store.get("Volume", "default", "models").await.unwrap();
        assert_eq!(v.status["phase"], "Available");
        assert_eq!(reconcile_volumes(&store).await.unwrap(), 0, "warned once");
        assert!(
            store.get("Volume", "default", "models").await.is_ok(),
            "standalone volumes are never GC'd by the controller"
        );
    }
}
