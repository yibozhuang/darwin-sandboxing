// SPDX-License-Identifier: MIT

//! The service controller. Every App with `ports` is its own Service: this keeps a
//! `Service` object's `status.endpoints` in sync with where the App's replicas run.
//! Endpoints are each replica's **overlay IP** (`100.64.N.h`) + port — the routable
//! per-sandbox address the app binds via the interposer — reported by the agent in
//! the heartbeat. Cluster DNS + env discovery return these,
//! so `<svc>.fleet` resolves to addresses reachable fleet-wide over the overlay.

use crate::liveness::Liveness;
use fleet_api::kinds::{AppSpec, ServiceSpec};
use fleet_api::{Object, Store};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Ensure a Service exists for each App with ports, with endpoints reflecting the
/// current placement + reported overlay IPs. Returns the number created/updated.
pub async fn reconcile_services(store: &Arc<dyn Store>, live: &Liveness) -> anyhow::Result<usize> {
    let apps = store.list("App", None).await?;
    let mut changed = 0;
    for app in &apps.items {
        let spec: AppSpec = serde_json::from_value(app.spec.clone()).unwrap_or_default();
        if spec.ports.is_empty() {
            continue;
        }
        let name = &app.metadata.name;
        let ns = &app.metadata.namespace;
        let placement: BTreeMap<String, String> = app
            .status
            .get("placement")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        let mut endpoints = Vec::new();
        for (replica, node) in &placement {
            // Only replicas passing their health check receive traffic (no-probe
            // replicas are reported ready by default, so they're always included).
            if !live.replica_ready(node, replica) {
                continue;
            }
            // The replica's overlay IP, as reported by its node in the heartbeat.
            if let Some(ip) = live.sandbox_ip(node, replica) {
                for port in &spec.ports {
                    endpoints.push(serde_json::json!({
                        "replica": replica,
                        "address": format!("{ip}:{port}"),
                    }));
                }
            }
        }
        let status = serde_json::json!({ "endpoints": endpoints });

        match store.get("Service", ns, name).await {
            Ok(existing) => {
                if existing.status != status {
                    let mut svc = existing;
                    svc.status = status;
                    let _ = store.update(svc).await;
                    changed += 1;
                }
            }
            Err(_) => {
                let mut svc = Object::new("Service", name).with_spec(&ServiceSpec {
                    app: name.clone(),
                    ports: spec.ports.clone(),
                });
                svc.metadata.namespace = ns.clone();
                svc.status = status;
                let _ = store.create(svc).await;
                changed += 1;
            }
        }
    }
    Ok(changed)
}

pub async fn run(store: Arc<dyn Store>, live: Liveness, resync: std::time::Duration) {
    use tokio_stream::StreamExt;
    let mut apps = store.watch("App");
    let mut tick = tokio::time::interval(resync);
    tracing::info!("service controller started");
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = apps.next() => {}
        }
        if let Err(e) = reconcile_services(&store, &live).await {
            tracing::warn!("service reconcile: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_api::MemoryStore;

    #[tokio::test]
    async fn builds_endpoints_from_reported_overlay_ips() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        for n in ["a", "b"] {
            store.create(Object::new("Node", n)).await.unwrap();
        }
        // an app with a port, placed across both nodes
        let mut app = Object::new("App", "web").with_spec(&AppSpec {
            image: "web:1".into(),
            replicas: 2,
            ports: vec![8080],
            ..Default::default()
        });
        app.status = serde_json::json!({ "placement": { "web-0": "a", "web-1": "b" } });
        store.create(app).await.unwrap();

        // Nodes report their sandboxes' overlay IPs + readiness via the heartbeat.
        let live = Liveness::default();
        live.record(
            "a",
            1,
            [("web-0".to_string(), "100.64.0.2".to_string())].into(),
            ["web-0".to_string()].into(),
        );
        live.record(
            "b",
            1,
            [("web-1".to_string(), "100.64.1.5".to_string())].into(),
            ["web-1".to_string()].into(),
        );

        assert_eq!(reconcile_services(&store, &live).await.unwrap(), 1);
        let svc = store.get("Service", "default", "web").await.unwrap();
        let addrs: Vec<&str> = svc.status["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["address"].as_str())
            .collect();
        assert!(
            addrs.contains(&"100.64.0.2:8080") && addrs.contains(&"100.64.1.5:8080"),
            "overlay-IP endpoints; got {addrs:?}"
        );
        assert_eq!(reconcile_services(&store, &live).await.unwrap(), 0); // idempotent
    }
}
