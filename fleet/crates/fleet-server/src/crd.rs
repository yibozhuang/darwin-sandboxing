// SPDX-License-Identifier: MIT

//! The ResourceDefinition controller. Applying a `ResourceDefinition` registers a
//! new kind at runtime — the generic apiserver then serves it (CRUD + watch) with
//! no new code or restart, fulfilling the "extend the API with custom resources"
//! goal. Registration is just adding to the kind registry the router already
//! resolves against.

use fleet_api::kinds::{KindInfo, ResourceDefinitionSpec};
use fleet_api::{register, Store};
use std::sync::Arc;

/// Register every ResourceDefinition currently in the store. Returns how many kinds
/// are now registered from RDs.
pub async fn reconcile_definitions(store: &Arc<dyn Store>) -> anyhow::Result<usize> {
    let rds = store.list("ResourceDefinition", None).await?;
    for rd in &rds.items {
        let spec: ResourceDefinitionSpec =
            serde_json::from_value(rd.spec.clone()).unwrap_or_default();
        if spec.kind.is_empty() || spec.plural.is_empty() {
            continue;
        }
        register(KindInfo {
            kind: spec.kind,
            api_version: "custom/v1".into(),
            namespaced: spec.namespaced,
            plural: spec.plural.to_ascii_lowercase(),
        });
    }
    Ok(rds.items.len())
}

pub async fn run(store: Arc<dyn Store>, resync: std::time::Duration) {
    use tokio_stream::StreamExt;
    let mut w = store.watch("ResourceDefinition");
    let mut tick = tokio::time::interval(resync);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = w.next() => {}
        }
        if let Err(e) = reconcile_definitions(&store).await {
            tracing::warn!("resourcedefinition reconcile: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_api::{resolve, MemoryStore, Object};

    #[tokio::test]
    async fn registering_a_definition_makes_the_kind_resolvable() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        assert!(resolve("widgets").is_none());
        let rd = Object::new("ResourceDefinition", "widgets").with_spec(&ResourceDefinitionSpec {
            kind: "Widget".into(),
            plural: "widgets".into(),
            namespaced: true,
        });
        store.create(rd).await.unwrap();
        reconcile_definitions(&store).await.unwrap();
        let k = resolve("widgets").expect("custom kind now resolvable");
        assert_eq!(k.kind, "Widget");
        assert!(k.namespaced);
    }
}
