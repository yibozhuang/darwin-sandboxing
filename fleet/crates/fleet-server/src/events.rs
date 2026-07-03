//! Events — a lightweight, TTL'd audit trail of what the control plane did
//! (scheduled a replica, marked a node down, …). Emitted on real transitions only,
//! served through the generic API (`fleet get events`), and swept so they don't
//! grow unbounded. This is the "why is my app doing X?" surface for ops + the web UI.

use fleet_api::{Object, Store};
use std::sync::Arc;
use std::time::Duration;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Record an event about `involved` (kind/name) in `namespace`. `etype` is
/// "Normal" or "Warning". Best-effort — a failed emit never breaks the caller.
pub async fn emit(
    store: &Arc<dyn Store>,
    etype: &str,
    reason: &str,
    involved_kind: &str,
    involved_name: &str,
    namespace: &str,
    message: &str,
) {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let name = format!("{}.{nanos:x}", reason.to_lowercase());
    let mut ev = Object::new("Event", &name);
    ev.metadata.namespace = namespace.to_string();
    ev.spec = serde_json::json!({
        "type": etype,
        "reason": reason,
        "involvedObject": { "kind": involved_kind, "name": involved_name },
        "message": message,
    });
    let _ = store.create(ev).await;
}

/// Periodically delete events older than `ttl` so they stay bounded.
pub async fn sweep(store: Arc<dyn Store>, ttl: Duration, every: Duration) {
    let mut tick = tokio::time::interval(every);
    loop {
        tick.tick().await;
        let Ok(list) = store.list("Event", None).await else {
            continue;
        };
        let cutoff = now_secs().saturating_sub(ttl.as_secs());
        for e in list.items {
            let created: u64 = e
                .metadata
                .creation_timestamp
                .as_deref()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if created < cutoff {
                let _ = store
                    .delete("Event", &e.metadata.namespace, &e.metadata.name)
                    .await;
            }
        }
    }
}
