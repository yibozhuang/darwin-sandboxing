// SPDX-License-Identifier: MIT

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

/// Build an Event object (pure; testable). The name is `<reason>.<nanos-hex>` so
/// events are unique + roughly time-ordered.
fn build_event(
    etype: &str,
    reason: &str,
    involved_kind: &str,
    involved_name: &str,
    namespace: &str,
    message: &str,
    nanos: u128,
) -> Object {
    let name = format!("{}.{nanos:x}", reason.to_lowercase());
    let mut ev = Object::new("Event", &name);
    ev.metadata.namespace = namespace.to_string();
    ev.spec = serde_json::json!({
        "type": etype,
        "reason": reason,
        "involvedObject": { "kind": involved_kind, "name": involved_name },
        "message": message,
    });
    ev
}

/// Whether an event created at `created` is older than `ttl_secs` as of `now`.
fn expired(created: u64, now: u64, ttl_secs: u64) -> bool {
    created < now.saturating_sub(ttl_secs)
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
    let ev = build_event(
        etype,
        reason,
        involved_kind,
        involved_name,
        namespace,
        message,
        nanos,
    );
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
        for e in list.items {
            let created: u64 = e
                .metadata
                .creation_timestamp
                .as_deref()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if expired(created, now_secs(), ttl.as_secs()) {
                let _ = store
                    .delete("Event", &e.metadata.namespace, &e.metadata.name)
                    .await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_event_object() {
        let ev = build_event(
            "Warning",
            "NodeNotReady",
            "Node",
            "node-a",
            "default",
            "expired",
            0x1a2b,
        );
        assert_eq!(ev.kind, "Event");
        assert_eq!(ev.metadata.name, "nodenotready.1a2b");
        assert_eq!(ev.metadata.namespace, "default");
        assert_eq!(ev.spec["type"], "Warning");
        assert_eq!(ev.spec["reason"], "NodeNotReady");
        assert_eq!(ev.spec["involvedObject"]["kind"], "Node");
        assert_eq!(ev.spec["involvedObject"]["name"], "node-a");
        assert_eq!(ev.spec["message"], "expired");
    }

    #[test]
    fn expiry_by_ttl() {
        // now=1000, ttl=100 -> anything created before 900 is expired
        assert!(expired(800, 1000, 100));
        assert!(!expired(950, 1000, 100));
        assert!(!expired(0, 50, 100)); // saturating: cutoff 0, nothing expired
    }
}
