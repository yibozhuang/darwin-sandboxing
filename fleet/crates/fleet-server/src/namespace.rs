// SPDX-License-Identifier: MIT

//! The namespace controller. Namespaces are the multi-tenancy boundary — the store
//! already scopes every resource by `(kind, namespace, name)` and clients select one
//! with `-n`. This keeps a first-class `Namespace` object for `default` and for every
//! namespace an App actually uses, so `fleet get namespaces` reflects reality.

use fleet_api::{Object, Store};
use std::collections::BTreeSet;
use std::sync::Arc;

pub async fn reconcile_namespaces(store: &Arc<dyn Store>) -> anyhow::Result<usize> {
    let mut used: BTreeSet<String> = BTreeSet::new();
    used.insert("default".to_string());
    for app in &store.list("App", None).await?.items {
        used.insert(app.metadata.namespace.clone());
    }
    let existing: BTreeSet<String> = store
        .list("Namespace", None)
        .await?
        .items
        .iter()
        .map(|n| n.metadata.name.clone())
        .collect();

    let mut created = 0;
    for ns in used.difference(&existing) {
        if store.create(Object::new("Namespace", ns)).await.is_ok() {
            created += 1;
        }
    }
    Ok(created)
}

pub async fn run(store: Arc<dyn Store>, resync: std::time::Duration) {
    use tokio_stream::StreamExt;
    let mut apps = store.watch("App");
    let mut tick = tokio::time::interval(resync);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = apps.next() => {}
        }
        if let Err(e) = reconcile_namespaces(&store).await {
            tracing::warn!("namespace reconcile: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_api::MemoryStore;

    #[tokio::test]
    async fn reflects_default_and_used_namespaces() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let mut app = Object::new("App", "web");
        app.metadata.namespace = "team-a".into();
        store.create(app).await.unwrap();

        reconcile_namespaces(&store).await.unwrap();
        let names: BTreeSet<String> = store
            .list("Namespace", None)
            .await
            .unwrap()
            .items
            .iter()
            .map(|n| n.metadata.name.clone())
            .collect();
        assert!(names.contains("default") && names.contains("team-a"));
        assert_eq!(reconcile_namespaces(&store).await.unwrap(), 0); // idempotent
    }
}
