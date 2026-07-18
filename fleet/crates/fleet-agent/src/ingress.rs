//! Ingress gateways (networking Layer 4, north-south). Each node runs a small TCP
//! proxy per `Ingress`: it listens on the ingress port and round-robins connections
//! across the target Service's replica endpoints (overlay IPs). An external DNS/L4-LB
//! spreads clients across the nodes' gateways. Local endpoints need no overlay;
//! cross-node endpoints ride it. Deliberately simple (L4 TCP passthrough).

use fleet_api::kinds::IngressSpec;
use fleet_api::Store;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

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

/// Decide which gateways to stop and which to (re)start, given the desired Ingresses
/// (`port -> service`) and the currently-running gateways (`port -> service`). Pure; testable.
/// A port must be stopped when it's no longer desired OR its service changed (incl. a port change,
/// which reads as the old port disappearing), and (re)started when desired but not already running
/// with the same service. This is what tears down a leaked listener on a port/service change —
/// without it the old gateway keeps the port bound until the agent is bounced.
fn plan_gateways(
    desired: &HashMap<u16, String>,
    running: &HashMap<u16, String>,
) -> (Vec<u16>, Vec<u16>) {
    let stop = running
        .iter()
        .filter(|(port, svc)| desired.get(port) != Some(svc))
        .map(|(port, _)| *port)
        .collect();
    let start = desired
        .iter()
        .filter(|(port, svc)| running.get(port) != Some(svc))
        .map(|(port, _)| *port)
        .collect();
    (stop, start)
}

/// Run the ingress controller: keep the service->endpoints map fresh and reconcile a
/// gateway per Ingress — starting new ones and **stopping** ones whose Ingress was removed
/// or whose port/service changed (so a changed port doesn't leak the old listener).
pub async fn run(store: Arc<dyn Store>, resync: std::time::Duration) {
    let endpoints: Endpoints = Arc::new(RwLock::new(HashMap::new()));
    // port -> (service, running gateway task)
    let mut gateways: HashMap<u16, (String, JoinHandle<()>)> = HashMap::new();
    let mut tick = tokio::time::interval(resync);
    loop {
        tick.tick().await;
        // Refresh service -> endpoints.
        if let Ok(list) = store.list("Service", None).await {
            *endpoints.write().unwrap() = service_endpoints(&list.items);
        }
        // Reconcile gateways against the desired Ingresses.
        if let Ok(list) = store.list("Ingress", None).await {
            let mut desired: HashMap<u16, String> = HashMap::new();
            for ing in list.items {
                let Ok(spec) = serde_json::from_value::<IngressSpec>(ing.spec.clone()) else {
                    continue;
                };
                if spec.port != 0 {
                    desired.insert(spec.port, spec.service);
                }
            }
            // A task that has exited (e.g. its bind failed) counts as not-running, so it's replanned.
            let running: HashMap<u16, String> = gateways
                .iter()
                .filter(|(_, (_, h))| !h.is_finished())
                .map(|(port, (svc, _))| (*port, svc.clone()))
                .collect();
            let (stop, start) = plan_gateways(&desired, &running);
            for port in stop {
                if let Some((_, h)) = gateways.remove(&port) {
                    h.abort(); // drops the listener -> frees the port
                    tracing::info!(port, "ingress gateway stopped");
                }
            }
            for port in start {
                if let Some((_, h)) = gateways.remove(&port) {
                    h.abort(); // clear a stale/exited handle before rebinding
                }
                if let Some(service) = desired.get(&port) {
                    let h = tokio::spawn(gateway(port, service.clone(), endpoints.clone()));
                    gateways.insert(port, (service.clone(), h));
                }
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

    #[test]
    fn gateway_plan_starts_stops_and_reroutes() {
        let m = |pairs: &[(u16, &str)]| -> HashMap<u16, String> {
            pairs.iter().map(|(p, s)| (*p, s.to_string())).collect()
        };
        let sorted = |mut v: Vec<u16>| {
            v.sort();
            v
        };

        // new Ingress -> start it, nothing to stop
        let (stop, start) = plan_gateways(&m(&[(3000, "web")]), &m(&[]));
        assert!(stop.is_empty());
        assert_eq!(start, vec![3000]);

        // unchanged -> leave it running
        let (stop, start) = plan_gateways(&m(&[(3000, "web")]), &m(&[(3000, "web")]));
        assert!(stop.is_empty() && start.is_empty());

        // deleted Ingress -> stop the gateway (frees the port)
        let (stop, start) = plan_gateways(&m(&[]), &m(&[(3000, "web")]));
        assert_eq!(stop, vec![3000]);
        assert!(start.is_empty());

        // THE REGRESSION: port change 1411 -> 8444 must tear down the old listener AND start the new
        let (stop, start) = plan_gateways(&m(&[(8444, "pid")]), &m(&[(1411, "pid")]));
        assert_eq!(stop, vec![1411]);
        assert_eq!(start, vec![8444]);

        // service change on the same port -> stop + restart that port
        let (stop, start) = plan_gateways(&m(&[(3000, "new")]), &m(&[(3000, "old")]));
        assert_eq!(stop, vec![3000]);
        assert_eq!(start, vec![3000]);

        // mixed: keep 3000, swap 1411->8444
        let (stop, start) = plan_gateways(
            &m(&[(3000, "web"), (8444, "pid")]),
            &m(&[(3000, "web"), (1411, "pid")]),
        );
        assert_eq!(sorted(stop), vec![1411]);
        assert_eq!(sorted(start), vec![8444]);
    }
}
