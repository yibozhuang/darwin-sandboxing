// SPDX-License-Identifier: MIT

//! The scheduler — a control-plane loop that assigns each App replica to a ready
//! Node and records the placement in the App's status. It is the *single writer*
//! of App status; agents read placement and run their share (and own their Node's
//! status). Placement is stored compactly as one map per App (object count scales
//! with Apps + Nodes, never with sandbox count — the scale model, docs/design.md).
//!
//! It also drives **rolling updates**, for the same reason it owns placement: the budget
//! (`max_unavailable`, `max_surge`, `canary`) is a property of the App across the whole
//! cluster, and a node can only see its own share of it. Each pass republishes
//! `status.rolling` — the replicas an agent is authorized to recreate right now — from
//! what the nodes report about their replicas (running the current spec, running an
//! outdated one, ready). Agents execute that list; they do not decide it.

use crate::liveness::Liveness;
use crate::placement::{app_key, Affinity};
use fleet_api::kinds::{replica_index, replica_name, AppSpec};
use fleet_api::{Object, Store};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// A node whose heartbeat is older than this (seconds) is treated as dead, and its
/// replicas are rescheduled onto live nodes.
pub const LEASE_TIMEOUT_SECS: u64 = 15;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A node is live if its heartbeat is fresh — from the in-memory liveness feed
/// (per-tick, never the store — the scale model) or, as a fallback during the
/// registration→first-heartbeat gap, from the stored `heartbeat` field.
fn is_live(node: &Object, now: u64, live: &Liveness) -> bool {
    if live.fresh(&node.metadata.name, LEASE_TIMEOUT_SECS) {
        return true;
    }
    node.status
        .get("heartbeat")
        .and_then(|v| v.as_u64())
        .is_some_and(|hb| now.saturating_sub(hb) < LEASE_TIMEOUT_SECS)
}

/// One scheduling pass: for every App, keep still-valid placements, (re)assign any
/// missing replicas round-robin across live nodes, drop stale ones, and write the
/// updated status only when it changed. Returns the number of Apps updated.
pub async fn schedule(
    store: &Arc<dyn Store>,
    live: &Liveness,
    cfg: &crate::placement::SchedulerConfig,
) -> anyhow::Result<usize> {
    let now = now_secs();
    let all_nodes = store.list("Node", None).await?;
    // Nodes that keep their existing replicas: live and not draining. A *draining*
    // node is evicted — its placements are dropped in pass 1 and rescheduled elsewhere.
    let ready_nodes: Vec<String> = all_nodes
        .items
        .iter()
        .filter(|n| is_live(n, now, live) && !draining(n))
        .map(|n| n.metadata.name.clone())
        .collect();

    // Sync each Node's durable ready flag to live reality — but only on a *ready-state
    // change*, never on sandbox_count churn. Writing per-sandbox-count would make store
    // writes scale with sandbox activity across every node (thousands of Raft writes per
    // pass at scale), starving real scheduling and re-waking this loop via the Node
    // watch. sandbox_count rides along when we already write (a ready flip); its live
    // value lives in Liveness, and /metrics reads it from there.
    for n in &all_nodes.items {
        let alive = is_live(n, now, live);
        let stored_ready = n
            .status
            .get("ready")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let live_sc = live.beat(&n.metadata.name).map(|b| b.sandbox_count);
        if alive == stored_ready {
            continue;
        }
        let mut nn = n.clone();
        nn.status["ready"] = serde_json::json!(alive);
        if let Some(c) = live_sc {
            nn.status["sandbox_count"] = serde_json::json!(c);
        }
        let _ = store.update(nn).await;
        if !alive && stored_ready {
            crate::events::emit(
                store,
                "Warning",
                "NodeNotReady",
                "Node",
                &n.metadata.name,
                "default",
                "node heartbeat expired; rescheduling its replicas",
            )
            .await;
        }
    }

    // Candidate nodes with capacity + labels (missing/zero capacity = unlimited, so
    // limits apply only when both request and capacity are set — backward compatible).
    // Allocation is seeded from still-valid placements in pass 1, then the pluggable
    // placement framework (filters + weighted scorers) picks nodes in pass 2.
    use crate::placement::{Load, NodeInfo, Replica};
    // Placement candidates: ready and *schedulable* (a cordoned node keeps its existing
    // replicas — it's in ready_nodes — but takes no new ones, so it's dropped here).
    let mut infos: Vec<NodeInfo> = all_nodes
        .items
        .iter()
        .filter(|n| ready_nodes.contains(&n.metadata.name) && !unschedulable(n))
        .map(|n| {
            let cpu = n
                .status
                .get("cpu_cores")
                .and_then(|v| v.as_f64())
                .filter(|c| *c > 0.0);
            let mem = n
                .status
                .get("memory_bytes")
                .and_then(|v| v.as_u64())
                .filter(|m| *m > 0);
            NodeInfo::new(
                n.metadata.name.clone(),
                n.metadata.labels.clone(),
                Load {
                    cpu: cpu.unwrap_or(f64::MAX),
                    mem: mem.unwrap_or(u64::MAX),
                },
            )
        })
        .collect();
    let idx: BTreeMap<String, usize> = infos
        .iter()
        .enumerate()
        .map(|(i, n)| (n.name.clone(), i))
        .collect();

    let apps = store.list("App", None).await?;
    let specs: Vec<AppSpec> = apps
        .items
        .iter()
        .map(|a| serde_json::from_value(a.spec.clone()).unwrap_or_default())
        .collect();
    let requests: Vec<Load> = specs
        .iter()
        .map(|s| Load {
            cpu: s.resources.cpu.unwrap_or(0.0),
            mem: s.resources.memory.unwrap_or(0),
        })
        .collect();
    // Apps are counted per node by their NAMESPACED key, and an App's cross-App affinity
    // is resolved in its own namespace — so two tenants that happen to name an App the
    // same neither spread against each other nor can steer one another's placement.
    let keys: Vec<String> = apps
        .items
        .iter()
        .map(|a| app_key(&a.metadata.namespace, &a.metadata.name))
        .collect();
    let affinities: Vec<Affinity> = apps
        .items
        .iter()
        .zip(&specs)
        .map(|(a, s)| match &s.affinity {
            None => Affinity::default(),
            Some(af) => Affinity {
                with: af
                    .with
                    .iter()
                    .map(|n| app_key(&a.metadata.namespace, n))
                    .collect(),
                away_from: af
                    .away_from
                    .iter()
                    .map(|n| app_key(&a.metadata.namespace, n))
                    .collect(),
                required: af.required,
            },
        })
        .collect();
    // How far a roll may advance right now (the canary gate) and how many replicas to
    // place, including any rolling-update headroom `max_surge` has earned.
    let limits: Vec<u32> = specs.iter().map(|s| s.canary_limit()).collect();
    let targets: Vec<u32> = (0..apps.items.len())
        .map(|i| surge_target(&apps.items[i], &specs[i], limits[i], live))
        .collect();

    // Pass 1: keep still-valid placements, accumulating their resource usage per node.
    let mut placements: Vec<BTreeMap<String, String>> = Vec::with_capacity(apps.items.len());
    for (i, app) in apps.items.iter().enumerate() {
        let target = targets[i];
        let name = &app.metadata.name;
        let mut placement = app.placement();
        placement.retain(|replica, node| {
            replica_index(name, replica).is_some_and(|k| k < target) && ready_nodes.contains(node)
        });
        for node in placement.values() {
            if let Some(&j) = idx.get(node) {
                infos[j].place(&keys[i], requests[i]);
            }
        }
        placements.push(placement);
    }

    // Pass 2: assign unplaced replicas with the cluster's holistic placement policy
    // (bin-pack + balance + app-spread, load-adaptive — see `placement`). Higher-priority
    // Apps are placed first, so they claim scarce capacity before lower-priority ones. A
    // replica that fits nowhere / matches no node stays pending.
    let mut order: Vec<usize> = (0..apps.items.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(specs[i].priority.unwrap_or(0)));
    // Build one profile for this pass, weighted for the *current* cluster fullness (seeded
    // by pass 1's retained placements) so the pack/spread trade-off adapts to real load.
    let cluster_util = if infos.is_empty() {
        0.0
    } else {
        infos.iter().map(|n| n.utilization()).sum::<f64>() / infos.len() as f64
    };
    let prof = cfg.profile(cluster_util);
    // Score only a bounded sample of nodes per replica so placement stays fast;
    // a rotating offset spreads replicas across the whole fleet.
    // Small clusters sample every node (no behavior change).
    let sample = infos.len().min(256.max(infos.len() / 20));
    let mut offset = 0usize;
    for i in order {
        let app = &apps.items[i];
        let (name, replicas) = (&app.metadata.name, targets[i]);
        for r in 0..replicas {
            let replica = replica_name(name, r);
            if placements[i].contains_key(&replica) {
                continue;
            }
            let pending = Replica {
                app: &keys[i],
                req: requests[i],
                selector: &specs[i].placement,
                affinity: &affinities[i],
            };
            // A node-selector may match only a few nodes; a random sample could miss them
            // all, so scan every node when a selector is set (the selector keeps it cheap).
            let s = if specs[i].placement.is_empty() {
                sample
            } else {
                infos.len()
            };
            if let Some(j) = prof.pick_sampled(&pending, &infos, s, offset) {
                infos[j].place(&keys[i], requests[i]);
                placements[i].insert(replica, infos[j].name.clone());
                offset = offset.wrapping_add(s.max(1)); // move the window each placement
            }
        }
    }

    // Preemption: a still-unplaced replica of a higher-priority App may evict one
    // lower-priority replica to make room (the victim becomes pending and reschedules
    // elsewhere / waits). Single-victim, best-effort — enough for the common case.
    let node_idx: BTreeMap<String, usize> = infos
        .iter()
        .enumerate()
        .map(|(j, n)| (n.name.clone(), j))
        .collect();
    // currently-placed replicas per node index: (priority, app_index, replica, request)
    let mut placed_on: BTreeMap<usize, Vec<(i32, usize, String, Load)>> = BTreeMap::new();
    for (ai, pl) in placements.iter().enumerate() {
        let prio = specs[ai].priority.unwrap_or(0);
        for (rep, node) in pl {
            if let Some(&j) = node_idx.get(node) {
                placed_on
                    .entry(j)
                    .or_default()
                    .push((prio, ai, rep.clone(), requests[ai]));
            }
        }
    }
    let mut preemptions: Vec<(usize, String, usize)> = Vec::new(); // (victim_app, victim_replica, taker_app)
    let order2: Vec<usize> = {
        let mut o: Vec<usize> = (0..apps.items.len()).collect();
        o.sort_by_key(|&i| std::cmp::Reverse(specs[i].priority.unwrap_or(0)));
        o
    };
    for i in order2 {
        let prio = specs[i].priority.unwrap_or(0);
        let name = apps.items[i].metadata.name.clone();
        for r in 0..targets[i] {
            let replica = replica_name(&name, r);
            if placements[i].contains_key(&replica) {
                continue;
            }
            // find a schedulable node where evicting one lower-priority victim fits us
            // (index needed for both `infos` and `placed_on`, and we mutate infos[j])
            #[allow(clippy::needless_range_loop)]
            for j in 0..infos.len() {
                // Replacing one victim releases exactly one address. A node already
                // above the limit cannot accommodate this replica through preemption.
                if infos[j].replicas > crate::subnet::SANDBOX_CAPACITY {
                    continue;
                }
                // Preemption is still bound by the App's HARD constraints — a
                // high-priority replica may only take a node it is actually eligible for,
                // by label and by a `required` cross-App affinity alike.
                if !crate::placement::matches_selector(&infos[j].labels, &specs[i].placement)
                    || !affinities[i].satisfied_by(&infos[j].app_replicas)
                {
                    continue;
                }
                let free_cpu = infos[j].cap.cpu - infos[j].used.cpu;
                let free_mem = infos[j].cap.mem.saturating_sub(infos[j].used.mem);
                let victim = placed_on.get(&j).and_then(|vs| {
                    vs.iter()
                        .enumerate()
                        .find_map(|(pos, (vp, vai, vrep, vreq))| {
                            (*vp < prio
                                && free_cpu + vreq.cpu >= requests[i].cpu
                                && free_mem.saturating_add(vreq.mem) >= requests[i].mem)
                                .then(|| (pos, *vai, vrep.clone(), *vreq))
                        })
                });
                if let Some((vpos, vai, vrep, vreq)) = victim {
                    placements[vai].remove(&vrep);
                    infos[j].unplace(&keys[vai], vreq);
                    placed_on.get_mut(&j).unwrap().remove(vpos);
                    infos[j].place(&keys[i], requests[i]);
                    placements[i].insert(replica.clone(), infos[j].name.clone());
                    placed_on
                        .entry(j)
                        .or_default()
                        .push((prio, i, replica.clone(), requests[i]));
                    preemptions.push((vai, vrep, i));
                    break;
                }
            }
        }
    }
    for (vai, vrep, tai) in &preemptions {
        crate::events::emit(
            store,
            "Warning",
            "Preempted",
            "App",
            &apps.items[*vai].metadata.name,
            &apps.items[*vai].metadata.namespace,
            &format!(
                "replica {vrep} preempted by higher-priority {}",
                apps.items[*tai].metadata.name
            ),
        )
        .await;
    }

    // Write updated status per App (only on change) + emit a Scheduled event.
    let mut changed = 0;
    for (i, app) in apps.items.iter().enumerate() {
        let placement = &placements[i];
        let placed = placement.len();
        let nodes: BTreeSet<&String> = placement.values().collect();
        // `readyReplicas` must be what the *agents report running*, not what we just
        // decided to place. Those differ whenever a replica can't actually start (bad
        // image, failing pull, crash-loop) — and reporting the placement count there made
        // `fleet get apps` show "3/3 READY" for an App whose every start was failing, which
        // is the worst possible lie for an orchestrator to tell. Placement is our intent;
        // liveness (fed by agent heartbeats) is the observed truth.
        let ready = placement
            .iter()
            .filter(|(replica, node)| live.replica_ready(node, replica))
            .count();
        // The rolling update, decided here rather than on each node — see the module docs.
        let (updated, rolling) = roll(&apps.items[i], &specs[i], limits[i], placement, ready, live);
        let new_status = serde_json::to_value(fleet_api::kinds::AppStatus {
            replicas: specs[i].replicas,
            ready_replicas: ready as u32,
            scheduled_replicas: placed as u32,
            updated_replicas: updated,
            placement: placement.clone(),
            rolling,
            // Per-replica usage and addresses are injected on read from liveness and
            // never stored (the scale model); serializing the empty maps keeps them out
            // of the object.
            usage: BTreeMap::new(),
            addresses: BTreeMap::new(),
        })
        .unwrap_or_default();
        // A stateful replica that changed nodes lost its node-local volume data (the
        // node it was on is gone). Surface it — the app layer must re-replicate.
        if !specs[i].volumes.is_empty() {
            let old: BTreeMap<String, String> = app
                .status
                .get("placement")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            for (replica, new_node) in placement {
                if old.get(replica).is_some_and(|o| o != new_node) {
                    crate::events::emit(
                        store,
                        "Warning",
                        "StatefulReplicaMoved",
                        "App",
                        &app.metadata.name,
                        &app.metadata.namespace,
                        &format!("{replica} rescheduled to {new_node}; node-local volume data not migrated"),
                    )
                    .await;
                }
            }
        }
        if app.status != new_status {
            let mut a: Object = app.clone();
            a.status = new_status;
            let _ = store.update(a).await;
            crate::events::emit(
                store,
                "Normal",
                "Scheduled",
                "App",
                &app.metadata.name,
                &app.metadata.namespace,
                &format!(
                    "placed {placed} replica(s) across {} node(s)",
                    nodes.len().max(1)
                ),
            )
            .await;
            changed += 1;
        }
    }
    Ok(changed)
}

/// How many replicas to place for this App: `spec.replicas`, plus `max_surge` while a
/// roll is in flight.
///
/// Surge replicas are ordinary replicas at the indices just past `replicas`. Granting them
/// only during a roll is what keeps the headroom temporary; the two conditions below are
/// what keep it from flapping mid-roll:
///
///   * **something to replace** — a node reports a replica still running an outdated spec.
///     Deliberately not "a replica isn't updated yet": on a first deploy nothing is
///     updated, and surging then would over-provision every new App;
///   * **and hold until finished** — once the headroom is placed, keep it while any
///     replica the canary lets roll is not yet reported updated. Without this the surge
///     would be withdrawn the moment the last outdated replica was *stopped* (a stopped
///     replica is no longer running an old spec), taking away the capacity that was
///     standing in for it.
///
/// Only replicas the canary gate lets roll are considered, or a canaried App — whose
/// remaining replicas stay outdated on purpose — would hold its surge for ever.
fn surge_target(app: &Object, spec: &AppSpec, limit: u32, live: &Liveness) -> u32 {
    let (base, surge) = (spec.replicas, spec.max_surge.unwrap_or(0));
    if surge == 0 {
        return base;
    }
    let name = &app.metadata.name;
    let placement = app.placement();
    let eligible = |r: &String| replica_index(name, r).is_some_and(|k| k < limit);
    let replacing = placement
        .iter()
        .any(|(r, n)| eligible(r) && live.replica_stale(n, r));
    let surged = placement
        .keys()
        .any(|r| replica_index(name, r).is_some_and(|k| k >= base));
    let done = (0..limit).all(|k| {
        let r = replica_name(name, k);
        placement
            .get(&r)
            .is_some_and(|n| live.replica_updated(n, &r))
    });
    if replacing || (surged && !done) {
        base.saturating_add(surge)
    } else {
        base
    }
}

/// The rolling update for one App: how many replicas are on the current spec, and which
/// ones an agent may recreate right now.
///
/// The budget is a simple availability floor. `ready` replicas are up (surge replicas
/// included — that is what buys the headroom), the floor is `replicas - max_unavailable`,
/// and the difference is how many more may go down. So `max_surge: 1, max_unavailable: 0`
/// waits for the extra replica to be ready and then rolls one, never dipping below
/// `replicas`; the default (`max_unavailable: 1`, no surge) rolls one at a time and dips
/// by one, exactly as before.
///
/// `max_unavailable: 0` without any surge would authorize nothing at all and the roll
/// would never start, so it is read as 1 — a budget of zero is only meaningful when
/// something else supplies the headroom.
fn roll(
    app: &Object,
    spec: &AppSpec,
    limit: u32,
    placement: &BTreeMap<String, String>,
    ready: usize,
    live: &Liveness,
) -> (u32, Vec<String>) {
    let name = &app.metadata.name;
    let on_current = |k: u32| {
        let r = replica_name(name, k);
        placement
            .get(&r)
            .is_some_and(|n| live.replica_updated(n, &r))
    };
    let updated = (0..spec.replicas).filter(|k| on_current(*k)).count() as u32;

    // Candidates, lowest index first: a replica the canary lets roll that a node reports
    // still running an outdated spec. Deterministic order, so a roll advances through the
    // App rather than jumping around it.
    let stale: Vec<String> = (0..limit)
        .map(|k| replica_name(name, k))
        .filter(|r| placement.get(r).is_some_and(|n| live.replica_stale(n, r)))
        .collect();
    if stale.is_empty() {
        return (updated, Vec::new());
    }
    let budget = match spec.max_unavailable {
        Some(n) if spec.max_surge.unwrap_or(0) > 0 => n,
        Some(n) => n.max(1),
        None => 1,
    };
    let floor = spec.replicas.saturating_sub(budget) as usize;
    let allowance = ready.saturating_sub(floor);
    (updated, stale.into_iter().take(allowance).collect())
}

/// Cordoned: `spec.unschedulable` — no new replicas placed here (existing kept).
fn unschedulable(node: &Object) -> bool {
    node.spec
        .get("unschedulable")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// Draining: `spec.draining` — existing replicas are evicted (rescheduled off).
fn draining(node: &Object) -> bool {
    node.spec
        .get("draining")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// Run the scheduler continuously: react to App/Node changes + resync on a tick.
pub async fn run(
    store: Arc<dyn Store>,
    live: Liveness,
    resync: std::time::Duration,
    cfg: crate::placement::SchedulerConfig,
) {
    use tokio_stream::StreamExt;
    let mut apps = store.watch("App");
    let mut nodes = store.watch("Node");
    let mut tick = tokio::time::interval(resync);
    tracing::info!(?cfg, "scheduler started");
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = apps.next() => {}
            _ = nodes.next() => {}
        }
        match schedule(&store, &live, &cfg).await {
            Ok(n) if n > 0 => tracing::info!(apps = n, "scheduled"),
            Ok(_) => {}
            Err(e) => tracing::warn!("schedule error: {e:#}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::placement::SchedulerConfig;
    use fleet_api::{kinds::AppSpec, MemoryStore};

    async fn node(store: &Arc<dyn Store>, name: &str, ready: bool) {
        let mut n = Object::new("Node", name);
        // ready nodes get a fresh heartbeat; "not ready" test nodes get none.
        n.status =
            serde_json::json!({ "ready": ready, "heartbeat": if ready { now_secs() } else { 0 } });
        store.create(n).await.unwrap();
    }

    async fn set_heartbeat(store: &Arc<dyn Store>, name: &str, hb: u64) {
        let mut n = store.get("Node", "default", name).await.unwrap();
        n.status["heartbeat"] = serde_json::json!(hb);
        store.update(n).await.unwrap();
    }
    async fn app(store: &Arc<dyn Store>, name: &str, replicas: u32) {
        store
            .create(Object::new("App", name).with_spec(&AppSpec {
                image: "x:1".into(),
                replicas,
                ..Default::default()
            }))
            .await
            .unwrap();
    }
    fn placement(o: &Object) -> BTreeMap<String, String> {
        o.placement()
    }

    #[tokio::test]
    async fn spreads_replicas_across_ready_nodes() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node(&store, "a", true).await;
        node(&store, "b", true).await;
        node(&store, "c", false).await; // not ready -> never assigned
        app(&store, "web", 4).await;

        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        let p = placement(&store.get("App", "default", "web").await.unwrap());
        assert_eq!(p.len(), 4, "all replicas placed");
        assert!(
            p.values().all(|n| n == "a" || n == "b"),
            "only ready nodes used"
        );
        // round-robin -> both nodes get some
        assert!(p.values().any(|n| n == "a") && p.values().any(|n| n == "b"));
    }

    #[tokio::test]
    async fn node_selector_keeps_apps_off_non_matching_nodes() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node(&store, "plain", true).await; // no labels
        store
            .create(Object::new("App", "gpu-job").with_spec(&AppSpec {
                image: "x:1".into(),
                replicas: 2,
                placement: BTreeMap::from([("gpu".to_string(), "true".to_string())]),
                ..Default::default()
            }))
            .await
            .unwrap();
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        let p = placement(&store.get("App", "default", "gpu-job").await.unwrap());
        assert!(p.is_empty(), "selector unmet -> unplaced, got {p:?}");

        // label the node -> now it can be placed
        let mut n = store.get("Node", "default", "plain").await.unwrap();
        n.metadata.labels.insert("gpu".into(), "true".into());
        store.update(n).await.unwrap();
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        assert_eq!(
            placement(&store.get("App", "default", "gpu-job").await.unwrap()).len(),
            2
        );
    }

    #[tokio::test]
    async fn scale_down_drops_extra_placements_and_is_idempotent() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node(&store, "a", true).await;
        app(&store, "web", 3).await;
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        assert_eq!(
            placement(&store.get("App", "default", "web").await.unwrap()).len(),
            3
        );

        // no changes -> no writes (stable)
        assert_eq!(
            schedule(&store, &Liveness::default(), &SchedulerConfig::default())
                .await
                .unwrap(),
            0,
            "idempotent"
        );

        // scale down to 1
        let mut a = store.get("App", "default", "web").await.unwrap();
        a.spec["replicas"] = serde_json::json!(1);
        store.update(a).await.unwrap();
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        assert_eq!(
            placement(&store.get("App", "default", "web").await.unwrap()).len(),
            1
        );
    }

    async fn node_cap(store: &Arc<dyn Store>, name: &str, cpu: f64) {
        let mut n = Object::new("Node", name);
        n.status = serde_json::json!({ "ready": true, "heartbeat": now_secs(), "cpu_cores": cpu });
        store.create(n).await.unwrap();
    }
    async fn app_cpu(store: &Arc<dyn Store>, name: &str, replicas: u32, cpu: f64) {
        store
            .create(Object::new("App", name).with_spec(&AppSpec {
                image: "x:1".into(),
                replicas,
                resources: fleet_api::kinds::Resources {
                    cpu: Some(cpu),
                    ..Default::default()
                },
                ..Default::default()
            }))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn respects_cpu_capacity_and_leaves_the_rest_pending() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node_cap(&store, "a", 2.0).await; // room for 2 x 1-cpu replicas
        node_cap(&store, "b", 2.0).await;
        app_cpu(&store, "web", 6, 1.0).await; // 6 x 1 cpu; total capacity is 4

        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        let p = placement(&store.get("App", "default", "web").await.unwrap());
        assert_eq!(p.len(), 4, "only 4 fit (2 per node); 2 stay pending");
        let on_a = p.values().filter(|n| *n == "a").count();
        let on_b = p.values().filter(|n| *n == "b").count();
        assert_eq!((on_a, on_b), (2, 2), "packed to capacity, spread evenly");
    }

    #[tokio::test]
    async fn high_priority_preempts_a_running_low_priority_replica() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node_cap(&store, "a", 2.0).await; // room for 2 x 1-cpu replicas
        app_cpu(&store, "low", 2, 1.0).await; // fills the node first
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        assert_eq!(
            placement(&store.get("App", "default", "low").await.unwrap()).len(),
            2
        );

        // a high-priority app arrives needing 1 cpu -> must preempt a low replica
        let hi = Object::new("App", "hi").with_spec(&AppSpec {
            image: "x:1".into(),
            replicas: 1,
            resources: fleet_api::kinds::Resources {
                cpu: Some(1.0),
                ..Default::default()
            },
            priority: Some(100),
            ..Default::default()
        });
        store.create(hi).await.unwrap();
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();

        assert_eq!(
            placement(&store.get("App", "default", "hi").await.unwrap()).len(),
            1,
            "hi placed"
        );
        assert_eq!(
            placement(&store.get("App", "default", "low").await.unwrap()).len(),
            1,
            "one low-priority replica was preempted to make room"
        );
    }

    #[tokio::test]
    async fn preemption_respects_node_selector() {
        // A high-priority replica must NOT preempt its way onto a node it isn't eligible
        // for (node-selector unmet) — even when that node is full of low-priority work.
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node_cap(&store, "plain", 2.0).await; // no gpu label
        app_cpu(&store, "low", 2, 1.0).await; // fills the node
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        assert_eq!(
            placement(&store.get("App", "default", "low").await.unwrap()).len(),
            2
        );

        // high-priority app needs a gpu node; none exists -> must stay pending, not evict.
        let hi = Object::new("App", "hi").with_spec(&AppSpec {
            image: "x:1".into(),
            replicas: 1,
            resources: fleet_api::kinds::Resources {
                cpu: Some(1.0),
                ..Default::default()
            },
            priority: Some(100),
            placement: BTreeMap::from([("gpu".to_string(), "true".to_string())]),
            ..Default::default()
        });
        store.create(hi).await.unwrap();
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        assert!(
            placement(&store.get("App", "default", "hi").await.unwrap()).is_empty(),
            "no eligible node -> stays pending (does not preempt onto an ineligible node)"
        );
        assert_eq!(
            placement(&store.get("App", "default", "low").await.unwrap()).len(),
            2,
            "low-priority replicas untouched (no valid preemption target)"
        );
    }

    #[tokio::test]
    async fn higher_priority_apps_claim_scarce_capacity_first() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node_cap(&store, "a", 2.0).await; // room for only 2 x 1-cpu replicas total
                                          // low priority app wants 2; high priority app wants 2 -> only one can fit
        app_cpu(&store, "low", 2, 1.0).await;
        let hi = Object::new("App", "hi").with_spec(&AppSpec {
            image: "x:1".into(),
            replicas: 2,
            resources: fleet_api::kinds::Resources {
                cpu: Some(1.0),
                ..Default::default()
            },
            priority: Some(100),
            ..Default::default()
        });
        store.create(hi).await.unwrap();

        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        let hi_p = placement(&store.get("App", "default", "hi").await.unwrap());
        let low_p = placement(&store.get("App", "default", "low").await.unwrap());
        assert_eq!(hi_p.len(), 2, "high-priority app fully placed");
        assert_eq!(
            low_p.len(),
            0,
            "low-priority app left pending (scarce capacity)"
        );
    }

    #[tokio::test]
    async fn placement_policy_is_cluster_wide_not_per_app() {
        // Placement strategy is a scheduler config, not an App field. The *same* App is
        // scheduled two ways purely by the cluster's SchedulerConfig.
        // Default policy: an App's replicas spread across nodes for availability.
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node_cap(&store, "a", 10.0).await;
        node_cap(&store, "b", 10.0).await;
        app_cpu(&store, "web", 3, 1.0).await;
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        let p = placement(&store.get("App", "default", "web").await.unwrap());
        let (wa, wb) = (
            p.values().filter(|n| *n == "a").count(),
            p.values().filter(|n| *n == "b").count(),
        );
        assert!(
            wa >= 1 && wb >= 1,
            "default policy spreads an App across nodes: {wa}/{wb}"
        );

        // Pack-only policy (operator tuning): the same shape of App consolidates onto one node.
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node_cap(&store, "a", 10.0).await;
        node_cap(&store, "b", 10.0).await;
        app_cpu(&store, "batch", 3, 1.0).await;
        let pack = SchedulerConfig {
            pack: 1.0,
            balance: 0.0,
            spread: 0.0,
            ..Default::default()
        };
        schedule(&store, &Liveness::default(), &pack).await.unwrap();
        let p = placement(&store.get("App", "default", "batch").await.unwrap());
        let (ba, bb) = (
            p.values().filter(|n| *n == "a").count(),
            p.values().filter(|n| *n == "b").count(),
        );
        assert!(
            (ba, bb) == (3, 0) || (ba, bb) == (0, 3),
            "pack policy consolidates one node: {ba}/{bb}"
        );
    }

    async fn set_spec_flag(store: &Arc<dyn Store>, node: &str, key: &str, val: bool) {
        let mut n = store.get("Node", "default", node).await.unwrap();
        n.spec[key] = serde_json::json!(val);
        store.update(n).await.unwrap();
    }

    #[tokio::test]
    async fn cordon_stops_new_placements_but_keeps_existing() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node(&store, "a", true).await;
        node(&store, "b", true).await;
        app(&store, "web", 2).await;
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        let before = placement(&store.get("App", "default", "web").await.unwrap());
        assert_eq!(before.len(), 2);

        // cordon 'a': its existing replica stays; scale-up goes only to 'b'.
        set_spec_flag(&store, "a", "unschedulable", true).await;
        let mut app = store.get("App", "default", "web").await.unwrap();
        app.spec["replicas"] = serde_json::json!(4);
        store.update(app).await.unwrap();
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        let after = placement(&store.get("App", "default", "web").await.unwrap());
        assert_eq!(after.len(), 4, "all placed");
        // any replica that was on 'a' before is still on 'a' (kept), new ones on 'b'
        let on_a_new = after.iter().filter(|(_, n)| *n == "a").count();
        let on_a_old = before.values().filter(|n| *n == "a").count();
        assert_eq!(on_a_new, on_a_old, "cordon added no new replicas to a");
    }

    #[tokio::test]
    async fn drain_evicts_replicas_to_other_nodes() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node(&store, "a", true).await;
        node(&store, "b", true).await;
        app(&store, "web", 4).await;
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        assert!(
            placement(&store.get("App", "default", "web").await.unwrap())
                .values()
                .any(|n| n == "a")
        );

        // drain 'a': its replicas move to 'b'.
        set_spec_flag(&store, "a", "draining", true).await;
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        let p = placement(&store.get("App", "default", "web").await.unwrap());
        assert_eq!(p.len(), 4, "all still placed");
        assert!(
            p.values().all(|n| n == "b"),
            "everything drained off a -> b"
        );
    }

    #[tokio::test]
    async fn no_ready_nodes_leaves_unplaced() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        app(&store, "web", 2).await;
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        assert!(placement(&store.get("App", "default", "web").await.unwrap()).is_empty());
    }

    // ---- rolling updates: canary, max_unavailable, max_surge -------------------------

    /// Report a node's replicas the way its agent does: every one of them ready, split
    /// into those on the current spec and those still running an outdated one. A replica
    /// named in neither is not running at all, which is the case the budget turns on.
    fn report(live: &Liveness, node: &str, updated: &[&str], stale: &[&str]) {
        let ready: BTreeSet<String> = updated.iter().chain(stale).map(|s| s.to_string()).collect();
        live.record_report(
            node,
            crate::liveness::Report {
                sandbox_count: ready.len() as u64,
                ready,
                updated: updated.iter().map(|s| s.to_string()).collect(),
                stale: stale.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            },
        );
    }

    fn rolling(o: &Object) -> Vec<String> {
        o.rolling().into_iter().collect()
    }

    /// An App with an explicit rollout policy, already placed on one node.
    async fn placed_app(
        store: &Arc<dyn Store>,
        name: &str,
        replicas: u32,
        node: &str,
        spec: AppSpec,
    ) {
        let placement: BTreeMap<String, String> = (0..replicas)
            .map(|i| (replica_name(name, i), node.to_string()))
            .collect();
        let mut o = Object::new("App", name).with_spec(&AppSpec {
            image: "web:1".into(),
            replicas,
            ..spec
        });
        o.status = serde_json::json!({ "placement": placement });
        store.create(o).await.unwrap();
    }

    #[tokio::test]
    async fn a_roll_advances_one_replica_at_a_time_by_default() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node(&store, "a", true).await;
        placed_app(&store, "web", 3, "a", AppSpec::default()).await;
        let live = Liveness::default();

        // All three up and outdated: the default budget (max_unavailable 1) authorizes
        // exactly one, and the lowest index first so a roll walks the App in order.
        report(&live, "a", &[], &["web-0", "web-1", "web-2"]);
        schedule(&store, &live, &SchedulerConfig::default())
            .await
            .unwrap();
        let app = store.get("App", "default", "web").await.unwrap();
        assert_eq!(rolling(&app), ["web-0"]);
        assert_eq!(app.status["updatedReplicas"], 0);

        // web-0 is now stopped (reported neither updated nor stale) — the budget is spent
        // until it comes back, even though two outdated replicas remain.
        report(&live, "a", &[], &["web-1", "web-2"]);
        schedule(&store, &live, &SchedulerConfig::default())
            .await
            .unwrap();
        let app = store.get("App", "default", "web").await.unwrap();
        assert!(
            rolling(&app).is_empty(),
            "nothing more may go down while one replica is down: {:?}",
            rolling(&app)
        );

        // It comes back on the new spec -> the next replica is authorized.
        report(&live, "a", &["web-0"], &["web-1", "web-2"]);
        schedule(&store, &live, &SchedulerConfig::default())
            .await
            .unwrap();
        let app = store.get("App", "default", "web").await.unwrap();
        assert_eq!(rolling(&app), ["web-1"]);
        assert_eq!(app.status["updatedReplicas"], 1);

        // Everything on the current spec -> the roll is over.
        report(&live, "a", &["web-0", "web-1", "web-2"], &[]);
        schedule(&store, &live, &SchedulerConfig::default())
            .await
            .unwrap();
        let app = store.get("App", "default", "web").await.unwrap();
        assert!(rolling(&app).is_empty());
        assert_eq!(app.status["updatedReplicas"], 3);
    }

    /// The budget is the App's, not each node's. Two nodes holding one outdated replica
    /// each must not both be told to recreate theirs — that is the whole reason the
    /// decision moved to the control plane.
    #[tokio::test]
    async fn the_budget_is_cluster_wide_not_per_node() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node(&store, "a", true).await;
        node(&store, "b", true).await;
        let mut o = Object::new("App", "web").with_spec(&AppSpec {
            image: "web:1".into(),
            replicas: 2,
            ..Default::default()
        });
        o.status = serde_json::json!({ "placement": { "web-0": "a", "web-1": "b" } });
        store.create(o).await.unwrap();

        let live = Liveness::default();
        report(&live, "a", &[], &["web-0"]);
        report(&live, "b", &[], &["web-1"]);
        schedule(&store, &live, &SchedulerConfig::default())
            .await
            .unwrap();
        assert_eq!(
            rolling(&store.get("App", "default", "web").await.unwrap()).len(),
            1,
            "one replica across the cluster, not one per node"
        );
    }

    #[tokio::test]
    async fn a_canary_holds_the_roll_at_a_percentage_until_promoted() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node(&store, "a", true).await;
        placed_app(
            &store,
            "web",
            4,
            "a",
            AppSpec {
                canary: Some(25), // ceil(4 * 25%) = 1 replica
                ..Default::default()
            },
        )
        .await;
        let live = Liveness::default();
        report(&live, "a", &[], &["web-0", "web-1", "web-2", "web-3"]);
        schedule(&store, &live, &SchedulerConfig::default())
            .await
            .unwrap();
        assert_eq!(
            rolling(&store.get("App", "default", "web").await.unwrap()),
            ["web-0"]
        );

        // The canary replica is on the new spec; the other three are outdated on purpose
        // and must NOT be authorized, budget or no budget.
        report(&live, "a", &["web-0"], &["web-1", "web-2", "web-3"]);
        schedule(&store, &live, &SchedulerConfig::default())
            .await
            .unwrap();
        let app = store.get("App", "default", "web").await.unwrap();
        assert!(rolling(&app).is_empty(), "held at the canary");
        assert_eq!(app.status["updatedReplicas"], 1);

        // Promote (what `fleet rollout promote` writes) -> the rest may roll.
        let mut a = store.get("App", "default", "web").await.unwrap();
        a.spec["canary"] = serde_json::json!(100);
        store.update(a).await.unwrap();
        schedule(&store, &live, &SchedulerConfig::default())
            .await
            .unwrap();
        assert_eq!(
            rolling(&store.get("App", "default", "web").await.unwrap()),
            ["web-1"]
        );
    }

    /// `max_surge: 1, max_unavailable: 0` — place the replacement first, take the old one
    /// down only once the extra replica is actually up, and withdraw the extra when the
    /// roll is over. Serving capacity never dips below `replicas`.
    #[tokio::test]
    async fn max_surge_adds_headroom_for_the_roll_and_withdraws_it_after() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node(&store, "a", true).await;
        placed_app(
            &store,
            "web",
            2,
            "a",
            AppSpec {
                max_surge: Some(1),
                max_unavailable: Some(0),
                ..Default::default()
            },
        )
        .await;
        let live = Liveness::default();

        // Steady state: two replicas, both current. No headroom is granted.
        report(&live, "a", &["web-0", "web-1"], &[]);
        schedule(&store, &live, &SchedulerConfig::default())
            .await
            .unwrap();
        let app = store.get("App", "default", "web").await.unwrap();
        assert_eq!(app.placement().len(), 2, "no surge outside a roll");

        // A new spec: both are outdated. The extra replica is placed, and nothing is
        // authorized to go down yet — it isn't up.
        report(&live, "a", &[], &["web-0", "web-1"]);
        schedule(&store, &live, &SchedulerConfig::default())
            .await
            .unwrap();
        let app = store.get("App", "default", "web").await.unwrap();
        assert_eq!(
            app.placement().len(),
            3,
            "headroom placed: {:?}",
            app.placement()
        );
        assert!(app.placement().contains_key("web-2"));
        assert!(
            rolling(&app).is_empty(),
            "nothing goes down before the replacement is up (max_unavailable: 0)"
        );

        // The surge replica comes up -> exactly one outdated replica may now go down.
        report(&live, "a", &["web-2"], &["web-0", "web-1"]);
        schedule(&store, &live, &SchedulerConfig::default())
            .await
            .unwrap();
        let app = store.get("App", "default", "web").await.unwrap();
        assert_eq!(rolling(&app), ["web-0"]);

        // web-0 is down mid-roll: the headroom must be KEPT (it is standing in for it),
        // even though no replica is reporting an outdated spec at this instant.
        report(&live, "a", &["web-2"], &["web-1"]);
        schedule(&store, &live, &SchedulerConfig::default())
            .await
            .unwrap();
        assert_eq!(
            store
                .get("App", "default", "web")
                .await
                .unwrap()
                .placement()
                .len(),
            3,
            "headroom held until the roll finishes"
        );

        // Roll complete -> the extra replica is withdrawn.
        report(&live, "a", &["web-0", "web-1", "web-2"], &[]);
        schedule(&store, &live, &SchedulerConfig::default())
            .await
            .unwrap();
        let app = store.get("App", "default", "web").await.unwrap();
        assert_eq!(app.placement().len(), 2, "headroom withdrawn");
        assert!(!app.placement().contains_key("web-2"));
    }

    /// `max_unavailable: 0` with no surge to supply the headroom would authorize nothing
    /// for ever. It is read as 1 so the roll still happens, rather than silently wedging.
    #[tokio::test]
    async fn zero_unavailable_without_surge_still_rolls() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node(&store, "a", true).await;
        placed_app(
            &store,
            "web",
            2,
            "a",
            AppSpec {
                max_unavailable: Some(0),
                ..Default::default()
            },
        )
        .await;
        let live = Liveness::default();
        report(&live, "a", &[], &["web-0", "web-1"]);
        schedule(&store, &live, &SchedulerConfig::default())
            .await
            .unwrap();
        assert_eq!(
            rolling(&store.get("App", "default", "web").await.unwrap()),
            ["web-0"]
        );
    }

    // ---- cross-App affinity ----------------------------------------------------------

    async fn app_with(store: &Arc<dyn Store>, name: &str, replicas: u32, spec: AppSpec) {
        store
            .create(Object::new("App", name).with_spec(&AppSpec {
                image: "x:1".into(),
                replicas,
                ..spec
            }))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn affinity_colocates_with_another_app() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node_cap(&store, "a", 10.0).await;
        node_cap(&store, "b", 10.0).await;
        // Pin `cache` to node b with a selector, then ask `web` to sit with it. Packing
        // and spread would otherwise be free to choose either node.
        let mut n = store.get("Node", "default", "b").await.unwrap();
        n.metadata.labels.insert("role".into(), "cache".into());
        store.update(n).await.unwrap();
        app_with(
            &store,
            "cache",
            1,
            AppSpec {
                placement: BTreeMap::from([("role".to_string(), "cache".to_string())]),
                ..Default::default()
            },
        )
        .await;
        app_with(
            &store,
            "web",
            2,
            AppSpec {
                affinity: Some(fleet_api::kinds::AppAffinity {
                    with: vec!["cache".into()],
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await;
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        let web = placement(&store.get("App", "default", "web").await.unwrap());
        assert!(
            web.values().all(|n| n == "b"),
            "web followed cache onto b: {web:?}"
        );
    }

    #[tokio::test]
    async fn required_anti_affinity_keeps_apps_off_each_others_nodes() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node_cap(&store, "a", 10.0).await;
        app_with(&store, "noisy", 1, AppSpec::default()).await;
        app_with(
            &store,
            "quiet",
            1,
            AppSpec {
                affinity: Some(fleet_api::kinds::AppAffinity {
                    away_from: vec!["noisy".into()],
                    required: true,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await;
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        assert_eq!(
            placement(&store.get("App", "default", "noisy").await.unwrap()).len(),
            1
        );
        assert!(
            placement(&store.get("App", "default", "quiet").await.unwrap()).is_empty(),
            "the only node runs `noisy`, so a REQUIRED anti-affinity leaves quiet pending"
        );

        // A second node satisfies it.
        node_cap(&store, "b", 10.0).await;
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        let q = placement(&store.get("App", "default", "quiet").await.unwrap());
        assert_eq!(q.values().collect::<Vec<_>>(), ["b"], "placed apart: {q:?}");
    }

    /// Affinity names an App **in the same namespace**. A same-named App next door is a
    /// different App and must not attract (or repel) anything.
    #[tokio::test]
    async fn affinity_does_not_reach_across_namespaces() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node_cap(&store, "a", 10.0).await;
        // `other/cache` is the only App named cache anywhere, and it is not ours.
        let mut cache = Object::new("App", "cache").with_spec(&AppSpec {
            image: "x:1".into(),
            replicas: 1,
            ..Default::default()
        });
        cache.metadata.namespace = "other".into();
        store.create(cache).await.unwrap();
        app_with(
            &store,
            "web",
            1,
            AppSpec {
                affinity: Some(fleet_api::kinds::AppAffinity {
                    with: vec!["cache".into()],
                    required: true,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await;
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        assert!(
            placement(&store.get("App", "default", "web").await.unwrap()).is_empty(),
            "another namespace's `cache` must not satisfy a required affinity"
        );
    }

    #[tokio::test]
    async fn dead_node_replicas_are_rescheduled() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        node(&store, "a", true).await;
        node(&store, "b", true).await;
        app(&store, "web", 4).await;
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        let p = placement(&store.get("App", "default", "web").await.unwrap());
        assert!(p.values().any(|n| n == "a"), "some replicas on a");

        // node 'a' dies: its heartbeat goes stale.
        set_heartbeat(&store, "a", now_secs().saturating_sub(60)).await;
        schedule(&store, &Liveness::default(), &SchedulerConfig::default())
            .await
            .unwrap();
        let p = placement(&store.get("App", "default", "web").await.unwrap());
        assert_eq!(p.len(), 4, "all replicas still placed");
        assert!(
            p.values().all(|n| n == "b"),
            "everything moved to the live node"
        );
        // the dead node is marked NotReady for observability
        let a = store.get("Node", "default", "a").await.unwrap();
        assert_eq!(a.status["ready"], false);
    }
}
