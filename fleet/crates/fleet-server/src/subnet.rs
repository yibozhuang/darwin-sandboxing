// SPDX-License-Identifier: MIT

//! Node-subnet IPAM (docs/networking.md, "IPAM"). Every node gets one `/24` out of
//! `100.64.0.0/10` (RFC 6598 CGNAT space, chosen so it never collides with the
//! underlay's RFC-1918 network). The agent then allocates per-sandbox IPs *within*
//! its `/24` locally, with zero coordination — so IPAM store objects scale with
//! **nodes**, not sandboxes. `/10` holds 16,384 `/24`s → 16K nodes before renumber.

use fleet_api::Store;
use std::collections::BTreeSet;
use std::sync::Arc;

/// The whole overlay range every node's `/24` comes out of.
///
/// Named once here because it is also a *scope*: the agent hands it to each sandbox as
/// `DSBX_BIND_NET`, and the bind interposer pins a connection's source address to the
/// sandbox's own IP only for destinations inside it — so a sandbox's cluster traffic
/// carries its identity while its egress to the internet keeps the node's address and
/// still works. A second spelling of this constant would silently mis-scope that.
pub const OVERLAY_CIDR: &str = "100.64.0.0/10";

/// Usable sandbox addresses in each node's /24: .0 is the network, .1 the gateway,
/// and .255 the broadcast address.
pub const SANDBOX_CAPACITY: usize = 253;

/// The `i`-th `/24` inside `100.64.0.0/10`: second octet 64..127, third 0..255.
fn subnet_for(index: u32) -> String {
    let b = 64 + (index / 256) as u8;
    let c = (index % 256) as u8;
    format!("100.{b}.{c}.0/24")
}

/// Parse a `100.b.c.0/24` back to its index within `100.64.0.0/10`, if it is one.
fn index_of(cidr: &str) -> Option<u32> {
    let base = cidr.strip_suffix(".0/24")?;
    let mut it = base.split('.');
    if it.next()? != "100" {
        return None;
    }
    let b: u32 = it.next()?.parse().ok()?;
    let c: u32 = it.next()?.parse().ok()?;
    if !(64..128).contains(&b) {
        return None;
    }
    Some((b - 64) * 256 + c)
}

/// Ensure every Node has a `subnet` assigned. Returns how many were newly assigned.
pub async fn reconcile_subnets(store: &Arc<dyn Store>) -> anyhow::Result<usize> {
    let nodes = store.list("Node", None).await?;
    let mut taken: BTreeSet<u32> = nodes
        .items
        .iter()
        .filter_map(|n| {
            n.status
                .get("subnet")
                .and_then(|v| v.as_str())
                .and_then(index_of)
        })
        .collect();

    let mut assigned = 0;
    for n in &nodes.items {
        if n.status.get("subnet").and_then(|v| v.as_str()).is_some() {
            continue;
        }
        let Some(idx) = (0..16_384).find(|i| !taken.contains(i)) else {
            tracing::warn!("out of node subnets (100.64.0.0/10 exhausted)");
            break;
        };
        taken.insert(idx);
        let mut node = n.clone();
        node.status["subnet"] = serde_json::json!(subnet_for(idx));
        if store.update(node).await.is_ok() {
            assigned += 1;
        }
    }
    Ok(assigned)
}

pub async fn run(store: Arc<dyn Store>, resync: std::time::Duration) {
    use tokio_stream::StreamExt;
    let mut nodes = store.watch("Node");
    let mut tick = tokio::time::interval(resync);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = nodes.next() => {}
        }
        if let Err(e) = reconcile_subnets(&store).await {
            tracing::warn!("subnet reconcile: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_api::{MemoryStore, Object};

    #[test]
    fn subnet_index_roundtrips_across_the_block() {
        for i in [0u32, 1, 255, 256, 257, 16_383] {
            assert_eq!(index_of(&subnet_for(i)), Some(i), "index {i}");
        }
        assert_eq!(subnet_for(0), "100.64.0.0/24");
        assert_eq!(subnet_for(256), "100.65.0.0/24");
        assert_eq!(subnet_for(16_383), "100.127.255.0/24");
    }

    #[tokio::test]
    async fn assigns_a_unique_subnet_per_node() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        for n in ["a", "b", "c"] {
            store.create(Object::new("Node", n)).await.unwrap();
        }
        assert_eq!(reconcile_subnets(&store).await.unwrap(), 3);
        assert_eq!(reconcile_subnets(&store).await.unwrap(), 0); // idempotent

        let subs: BTreeSet<String> = store
            .list("Node", None)
            .await
            .unwrap()
            .items
            .iter()
            .filter_map(|n| {
                n.status
                    .get("subnet")
                    .and_then(|v| v.as_str())
                    .map(String::from)
            })
            .collect();
        assert_eq!(subs.len(), 3, "three distinct subnets");
        assert!(subs.iter().all(|s| s.starts_with("100.")));
    }
}
