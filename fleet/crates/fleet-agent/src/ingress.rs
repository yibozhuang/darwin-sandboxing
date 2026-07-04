//! Ingress gateways (networking Layer 4, north-south). Each node runs a small TCP
//! proxy per `Ingress`: it listens on the ingress port and round-robins connections
//! across the target Service's replica endpoints (overlay IPs). An external DNS/L4-LB
//! spreads clients across the nodes' gateways. Local endpoints need no overlay;
//! cross-node endpoints ride it. Deliberately simple (L4 TCP passthrough).

use fleet_api::kinds::IngressSpec;
use fleet_api::Store;
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use tokio::net::{TcpListener, TcpStream};

/// service name -> its replica endpoints ("ip:port"), refreshed from the store.
type Endpoints = Arc<RwLock<HashMap<String, Vec<String>>>>;

/// Build the service -> endpoints map from Service objects (pure; testable).
fn service_endpoints(items: &[fleet_api::Object]) -> HashMap<String, Vec<String>> {
    items
        .iter()
        .map(|svc| {
            let eps: Vec<String> = svc
                .status
                .get("endpoints")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|e| e.get("address").and_then(|x| x.as_str()).map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            (svc.metadata.name.clone(), eps)
        })
        .collect()
}

/// Round-robin pick from a backend list (pure; testable). `None` if there are none.
fn pick_endpoint(eps: &[String], counter: usize) -> Option<&String> {
    if eps.is_empty() {
        None
    } else {
        Some(&eps[counter % eps.len()])
    }
}

/// Run the ingress controller: keep the service->endpoints map fresh and start a
/// gateway (once) for each Ingress.
pub async fn run(store: Arc<dyn Store>, resync: std::time::Duration) {
    let endpoints: Endpoints = Arc::new(RwLock::new(HashMap::new()));
    let mut started: BTreeSet<u16> = BTreeSet::new();
    let mut tick = tokio::time::interval(resync);
    loop {
        tick.tick().await;
        // Refresh service -> endpoints.
        if let Ok(list) = store.list("Service", None).await {
            *endpoints.write().unwrap() = service_endpoints(&list.items);
        }
        // Start a gateway for any new Ingress.
        if let Ok(list) = store.list("Ingress", None).await {
            for ing in list.items {
                let spec: IngressSpec = match serde_json::from_value(ing.spec.clone()) {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                if spec.port == 0 || !started.insert(spec.port) {
                    continue;
                }
                tokio::spawn(gateway(spec.port, spec.service, endpoints.clone()));
            }
        }
    }
}

/// One gateway: listen on `port`, round-robin each connection to a `service` endpoint.
async fn gateway(port: u16, service: String, endpoints: Endpoints) {
    let listener = match TcpListener::bind(("0.0.0.0", port)).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(port, "ingress gateway bind failed: {e}");
            return;
        }
    };
    tracing::info!(port, %service, "ingress gateway listening");
    let rr = Arc::new(AtomicUsize::new(0));
    loop {
        let Ok((client, _)) = listener.accept().await else {
            continue;
        };
        let eps = endpoints
            .read()
            .unwrap()
            .get(&service)
            .cloned()
            .unwrap_or_default();
        let Some(target) = pick_endpoint(&eps, rr.fetch_add(1, Ordering::Relaxed)).cloned() else {
            continue; // no backends
        };
        tokio::spawn(proxy(client, target));
    }
}

/// Proxy bytes both ways between the client and a chosen backend endpoint.
async fn proxy(mut client: TcpStream, target: String) {
    if let Ok(mut upstream) = TcpStream::connect(&target).await {
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_api::Object;

    #[test]
    fn builds_service_endpoint_map() {
        let mut svc = Object::new("Service", "web");
        svc.status = serde_json::json!({ "endpoints": [
            { "replica": "web-0", "address": "100.64.0.2:8080" },
            { "replica": "web-1", "address": "100.64.0.3:8080" },
        ]});
        let mut empty = Object::new("Service", "idle"); // no endpoints -> empty vec
        empty.status = serde_json::json!({});
        let map = service_endpoints(&[svc, empty]);
        assert_eq!(map["web"], vec!["100.64.0.2:8080", "100.64.0.3:8080"]);
        assert!(map["idle"].is_empty());
    }

    #[test]
    fn round_robin_picks_and_wraps() {
        let eps = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        assert_eq!(pick_endpoint(&eps, 0), Some(&"a".to_string()));
        assert_eq!(pick_endpoint(&eps, 1), Some(&"b".to_string()));
        assert_eq!(pick_endpoint(&eps, 3), Some(&"a".to_string())); // wraps
        assert_eq!(pick_endpoint(&[], 0), None); // no backends
    }
}
