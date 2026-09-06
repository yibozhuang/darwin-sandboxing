// SPDX-License-Identifier: MIT

//! The network control plane. Every `Network` referenced by an App is given a
//! stable private /24 out of `127.30.0.0/16` (the same loopback range the proven
//! `keg::network` pf-isolation uses). This is the *addressing* half — allocation is
//! pure and testable here; the agent enforces isolation (dedicated uid + pf) on the
//! node, root-required, in P4b. CIDRs are first-come and persisted in
//! `Network.status.cidr`, so they never collide or move.

use fleet_api::kinds::AppSpec;
use fleet_api::{Object, Store};
use std::collections::BTreeSet;
use std::sync::Arc;

/// Third octet of a `127.30.k.0/24` CIDR string, if it is one.
fn third_octet(cidr: &str) -> Option<u8> {
    cidr.strip_prefix("127.30.")?
        .split('.')
        .next()?
        .parse()
        .ok()
}

/// Ensure every network referenced by an App exists as a `Network` object with a
/// unique allocated /24. Returns the number of networks created.
pub async fn reconcile_networks(store: &Arc<dyn Store>) -> anyhow::Result<usize> {
    // Networks referenced by Apps.
    let mut referenced: BTreeSet<String> = BTreeSet::new();
    for app in &store.list("App", None).await?.items {
        let spec: AppSpec = serde_json::from_value(app.spec.clone()).unwrap_or_default();
        referenced.extend(spec.networks);
    }

    let existing = store.list("Network", None).await?;
    let existing_names: BTreeSet<String> = existing
        .items
        .iter()
        .map(|n| n.metadata.name.clone())
        .collect();
    let mut taken: BTreeSet<u8> = existing
        .items
        .iter()
        .filter_map(|n| {
            n.status
                .get("cidr")
                .and_then(|v| v.as_str())
                .and_then(third_octet)
        })
        .collect();

    let mut created = 0;
    for name in referenced {
        if existing_names.contains(&name) {
            continue;
        }
        // Allocate the next free /24 in 127.30.0.0/16.
        let Some(k) = (1u8..=254).find(|k| !taken.contains(k)) else {
            tracing::warn!("out of network CIDRs (127.30.0.0/16 exhausted)");
            break;
        };
        taken.insert(k);
        let mut net = Object::new("Network", &name);
        net.status = serde_json::json!({ "cidr": format!("127.30.{k}.0/24") });
        if store.create(net).await.is_ok() {
            created += 1;
        }
    }
    Ok(created)
}

/// Run the network controller: react to App changes + resync.
pub async fn run(store: Arc<dyn Store>, resync: std::time::Duration) {
    use tokio_stream::StreamExt;
    let mut apps = store.watch("App");
    let mut tick = tokio::time::interval(resync);
    tracing::info!("network controller started");
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = apps.next() => {}
        }
        match reconcile_networks(&store).await {
            Ok(n) if n > 0 => tracing::info!(networks = n, "allocated network CIDRs"),
            Ok(_) => {}
            Err(e) => tracing::warn!("network reconcile: {e:#}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_api::MemoryStore;

    async fn app_with_nets(store: &Arc<dyn Store>, name: &str, nets: &[&str]) {
        store
            .create(Object::new("App", name).with_spec(&AppSpec {
                image: "x:1".into(),
                replicas: 1,
                networks: nets.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            }))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn allocates_a_unique_cidr_per_network() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        app_with_nets(&store, "web", &["frontend", "backend"]).await;
        app_with_nets(&store, "api", &["backend"]).await; // shares 'backend'

        assert_eq!(
            reconcile_networks(&store).await.unwrap(),
            2,
            "two networks created"
        );
        // idempotent: already allocated
        assert_eq!(reconcile_networks(&store).await.unwrap(), 0);

        let fe = store.get("Network", "default", "frontend").await.unwrap();
        let be = store.get("Network", "default", "backend").await.unwrap();
        let (fc, bc) = (
            fe.status["cidr"].as_str().unwrap(),
            be.status["cidr"].as_str().unwrap(),
        );
        assert!(fc.starts_with("127.30.") && bc.starts_with("127.30."));
        assert_ne!(fc, bc, "distinct networks get distinct CIDRs");
    }

    #[tokio::test]
    async fn reuses_existing_cidr_and_fills_gaps() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        // pre-existing network pinned to .5
        let mut pinned = Object::new("Network", "pinned");
        pinned.status = serde_json::json!({ "cidr": "127.30.5.0/24" });
        store.create(pinned).await.unwrap();

        app_with_nets(&store, "web", &["pinned", "new"]).await;
        reconcile_networks(&store).await.unwrap();

        // pinned keeps .5; new gets some other free octet
        assert_eq!(
            store
                .get("Network", "default", "pinned")
                .await
                .unwrap()
                .status["cidr"],
            "127.30.5.0/24"
        );
        let new = store.get("Network", "default", "new").await.unwrap();
        assert_ne!(new.status["cidr"], "127.30.5.0/24");
    }
}
