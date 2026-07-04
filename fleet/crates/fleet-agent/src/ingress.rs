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
            let mut map = HashMap::new();
            for svc in list.items {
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
                map.insert(svc.metadata.name, eps);
            }
            *endpoints.write().unwrap() = map;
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
        let eps = endpoints.read().unwrap().get(&service).cloned().unwrap_or_default();
        if eps.is_empty() {
            continue; // no backends
        }
        let target = eps[rr.fetch_add(1, Ordering::Relaxed) % eps.len()].clone();
        tokio::spawn(proxy(client, target));
    }
}

/// Proxy bytes both ways between the client and a chosen backend endpoint.
async fn proxy(mut client: TcpStream, target: String) {
    if let Ok(mut upstream) = TcpStream::connect(&target).await {
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    }
}
