//! The service controller. Every App with `ports` is its own Service: this keeps a
//! `Service` object's `status.endpoints` in sync with where the App's replicas
//! actually run (node address + port). Because dsbx sandboxes share the host
//! network, a replica on node X is reachable at X's real IP:port across the fleet —
//! so these endpoints are directly usable for cross-node service discovery
//! (surfaced to sandboxes by the agent in P4c-2).

use fleet_api::kinds::{AppSpec, ServiceSpec};
use fleet_api::{Object, Store};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Host part of a node's advertised address ("http://host:port" -> "host").
fn host_of(addr: &str) -> Option<String> {
    addr.strip_prefix("http://")
        .unwrap_or(addr)
        .split(':')
        .next()
        .map(str::to_string)
}

/// Ensure a Service exists for each App with ports, with endpoints reflecting the
/// current placement. Returns the number of Services created/updated.
pub async fn reconcile_services(store: &Arc<dyn Store>) -> anyhow::Result<usize> {
    let nodes = store.list("Node", None).await?;
    let node_host: BTreeMap<String, String> = nodes
        .items
        .iter()
        .filter_map(|n| {
            let addr = n.status.get("address")?.as_str()?;
            Some((n.metadata.name.clone(), host_of(addr)?))
        })
        .collect();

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
            if let Some(host) = node_host.get(node) {
                for port in &spec.ports {
                    endpoints.push(serde_json::json!({
                        "replica": replica,
                        "address": format!("{host}:{port}"),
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

pub async fn run(store: Arc<dyn Store>, resync: std::time::Duration) {
    use tokio_stream::StreamExt;
    let mut apps = store.watch("App");
    let mut tick = tokio::time::interval(resync);
    tracing::info!("service controller started");
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = apps.next() => {}
        }
        if let Err(e) = reconcile_services(&store).await {
            tracing::warn!("service reconcile: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_api::MemoryStore;

    #[tokio::test]
    async fn builds_endpoints_from_placement() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        // two nodes with advertised addresses
        for (n, h) in [("a", "10.0.0.1"), ("b", "10.0.0.2")] {
            let mut node = Object::new("Node", n);
            node.status = serde_json::json!({ "address": format!("http://{h}:9000") });
            store.create(node).await.unwrap();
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

        assert_eq!(reconcile_services(&store).await.unwrap(), 1);
        let svc = store.get("Service", "default", "web").await.unwrap();
        let eps = svc.status["endpoints"].as_array().unwrap();
        let addrs: Vec<&str> = eps.iter().filter_map(|e| e["address"].as_str()).collect();
        assert!(addrs.contains(&"10.0.0.1:8080") && addrs.contains(&"10.0.0.2:8080"));
        // idempotent
        assert_eq!(reconcile_services(&store).await.unwrap(), 0);
    }
}
