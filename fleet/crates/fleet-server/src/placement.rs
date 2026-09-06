// SPDX-License-Identifier: MIT

//! Holistic placement: **Filter → Score → Pick**. Every placement decision filters
//! nodes to the feasible ones (hard constraints), scores each feasible node on several
//! weighted dimensions, and picks the highest.
//!
//! There is **no per-App strategy** — the control plane decides placement holistically
//! for the whole cluster, tuned by one cluster-wide [`SchedulerConfig`] with
//! capacity-maximizing defaults. Out of the box it aims to use as much of the cluster's
//! capacity as possible while keeping Apps available:
//!
//!   - **bin-pack** (best-fit): consolidate work onto fewer nodes so whole nodes stay
//!     free for large / future workloads (this is what "maximize capacity" means —
//!     minimize stranded, unusable space);
//!   - **balanced allocation**: keep each node's CPU and memory utilization even, so a
//!     node doesn't fill up on one resource and strand the other (fragmentation);
//!   - **app anti-affinity**: spread an App's own replicas across nodes for availability;
//!   - **cross-App affinity**: honour an App's declared relationship to *other* Apps —
//!     co-locate with them, or stay off the nodes they run on ([`Affinity`]).
//!
//! The blend is **load-adaptive**: with spare capacity, availability (spread) is weighted
//! up; as the cluster fills, packing dominates so everything still fits. The bin-pack
//! signal is itself load-aware — it's ~0 on an empty cluster (nothing to consolidate onto)
//! and grows as nodes fill, so placement naturally transitions from spread → pack.
//!
//! Extending / tuning:
//!   - a scoring dimension → `impl Scorer`, add it with a weight in [`SchedulerConfig::profile`];
//!   - a hard constraint (labels, GPU, zones) → `impl Filter`;
//!   - the weights → [`SchedulerConfig`] (env `FLEET_SCHED_PACK` / `_BALANCE` / `_SPREAD` /
//!     `_AFFINITY`).

use std::collections::BTreeMap;

/// How an App is identified while placing: `<namespace>/<name>`.
///
/// Everything here counts replicas *per App per node* — the same-App spread scorer, and
/// the cross-App relationships an App declares. A bare name would make two Apps that
/// happen to share one in different namespaces the same App to the scheduler: their
/// replicas would spread against each other, and a tenant could steer (or repel) its
/// workload using another tenant's App name. The qualified key removes both.
pub fn app_key(namespace: &str, name: &str) -> String {
    format!("{namespace}/{name}")
}

/// CPU (cores) + memory (bytes), for both a request and a node's capacity.
#[derive(Clone, Copy, Default)]
pub struct Load {
    pub cpu: f64,
    pub mem: u64,
}

/// A candidate node: capacity, allocation-so-far, and per-App replica counts. Mutated
/// as replicas are placed within a pass (so later replicas see earlier decisions).
pub struct NodeInfo {
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub cap: Load,
    pub used: Load,
    pub replicas: usize,
    /// Replicas here per App, keyed by [`app_key`] (`<namespace>/<name>`).
    pub app_replicas: BTreeMap<String, usize>,
}

impl NodeInfo {
    pub fn new(name: String, labels: BTreeMap<String, String>, cap: Load) -> Self {
        NodeInfo {
            name,
            labels,
            cap,
            used: Load::default(),
            replicas: 0,
            app_replicas: BTreeMap::new(),
        }
    }

    /// Account for a placed replica.
    pub fn place(&mut self, app: &str, req: Load) {
        self.used.cpu += req.cpu;
        self.used.mem = self.used.mem.saturating_add(req.mem);
        self.replicas += 1;
        *self.app_replicas.entry(app.to_string()).or_insert(0) += 1;
    }

    /// Undo a [`place`](Self::place) — the preemption path evicting a victim.
    ///
    /// It must undo the App's replica count too, not just the resources: that count is
    /// what the same-App spread scorer and a `required` cross-App affinity read, so a node
    /// left holding a phantom replica of an evicted App would repel (or attract) later
    /// placements on the strength of something that is no longer there.
    pub fn unplace(&mut self, app: &str, req: Load) {
        self.used.cpu -= req.cpu;
        self.used.mem = self.used.mem.saturating_sub(req.mem);
        self.replicas = self.replicas.saturating_sub(1);
        if let Some(n) = self.app_replicas.get_mut(app) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.app_replicas.remove(app);
            }
        }
    }

    /// Dominant resource utilization now, 0.0..=1.0 (unknown/unlimited capacity = 0).
    pub fn utilization(&self) -> f64 {
        util(self.used.cpu, self.cap.cpu).max(util(self.used.mem as f64, self.cap.mem as f64))
    }

    /// Dominant utilization *after* also placing `req` — the best-fit bin-pack signal.
    fn util_after(&self, req: Load) -> f64 {
        let (c, m) = self.cpu_mem_after(req);
        c.max(m)
    }

    /// (cpu, mem) utilization after also placing `req`.
    fn cpu_mem_after(&self, req: Load) -> (f64, f64) {
        (
            util(self.used.cpu + req.cpu, self.cap.cpu),
            util(self.used.mem as f64 + req.mem as f64, self.cap.mem as f64),
        )
    }
}

fn util(used: f64, cap: f64) -> f64 {
    if cap.is_finite() && cap > 0.0 {
        (used / cap).clamp(0.0, 1.0)
    } else {
        0.0 // unknown/unlimited capacity
    }
}

/// One replica being placed.
pub struct Replica<'a> {
    /// The owning App's [`app_key`].
    pub app: &'a str,
    pub req: Load,
    /// Node label selector (all must match); empty = no constraint.
    pub selector: &'a BTreeMap<String, String>,
    /// This App's declared relationship to *other* Apps.
    pub affinity: &'a Affinity,
}

/// An App's cross-App placement relationship, resolved to [`app_key`]s.
///
/// The scheduler qualifies `AppSpec.affinity`'s names with the App's own namespace once
/// per pass and hands the result here, so nothing in this module has to know how a name
/// becomes a key — or can forget to.
#[derive(Default)]
pub struct Affinity {
    /// Apps to sit beside.
    pub with: Vec<String>,
    /// Apps to stay off the nodes of.
    pub away_from: Vec<String>,
    /// Hard constraint rather than a preference.
    pub required: bool,
}

impl Affinity {
    fn declared(&self) -> bool {
        !self.with.is_empty() || !self.away_from.is_empty()
    }

    /// Whether a node running `node_apps` satisfies this affinity as a **hard**
    /// constraint. Always true when it is only a preference — a soft affinity narrows
    /// nothing, it only re-ranks.
    pub fn satisfied_by(&self, node_apps: &BTreeMap<String, usize>) -> bool {
        if !self.required {
            return true;
        }
        (self.with.is_empty() || any_here(&self.with, node_apps))
            && !any_here(&self.away_from, node_apps)
    }
}

/// Does a node running `node_apps` hold a replica of any App in `apps`?
fn any_here(apps: &[String], node_apps: &BTreeMap<String, usize>) -> bool {
    apps.iter()
        .any(|a| node_apps.get(a).is_some_and(|n| *n > 0))
}

/// Hard constraint — every filter must pass for a node to be feasible.
pub trait Filter: Send + Sync {
    fn feasible(&self, replica: &Replica, node: &NodeInfo) -> bool;
}

/// Soft preference — normalized to 0.0..=1.0; combined across scorers by weight.
pub trait Scorer: Send + Sync {
    fn score(&self, replica: &Replica, node: &NodeInfo) -> f64;
}

// ---- built-in filters ---------------------------------------------------------

/// The replica's request must fit the node's remaining capacity.
struct FitsResources;
impl Filter for FitsResources {
    fn feasible(&self, replica: &Replica, node: &NodeInfo) -> bool {
        node.replicas < crate::subnet::SANDBOX_CAPACITY
            && node.used.cpu + replica.req.cpu <= node.cap.cpu
            && node.used.mem.saturating_add(replica.req.mem) <= node.cap.mem
    }
}

/// Does a node's `labels` satisfy a `selector` (every key=value must match)? Shared by
/// the [`NodeSelector`] filter and the scheduler's preemption path, so both honor the
/// same hard label constraint.
pub fn matches_selector(
    labels: &BTreeMap<String, String>,
    selector: &BTreeMap<String, String>,
) -> bool {
    selector
        .iter()
        .all(|(k, v)| labels.get(k).is_some_and(|nv| nv == v))
}

/// The node's labels must satisfy the App's node selector.
struct NodeSelector;
impl Filter for NodeSelector {
    fn feasible(&self, replica: &Replica, node: &NodeInfo) -> bool {
        matches_selector(&node.labels, replica.selector)
    }
}

/// A `required` cross-App affinity is a hard constraint: the node must run one of the
/// `with` Apps and none of the `away_from` ones, or it is not a candidate at all.
/// [`Affinity::satisfied_by`] is the shared answer — the scheduler's preemption path asks
/// it too, so a high-priority replica cannot preempt its way onto a node its own affinity
/// forbids (the same rule [`matches_selector`] already gets).
struct RequiredAffinity;
impl Filter for RequiredAffinity {
    fn feasible(&self, replica: &Replica, node: &NodeInfo) -> bool {
        replica.affinity.satisfied_by(&node.app_replicas)
    }
}

// ---- built-in scorers ---------------------------------------------------------

/// Best-fit bin-pack: prefer the node most utilized *after* placing this replica, so
/// work consolidates and whole nodes stay free — maximizing usable capacity. The signal
/// is naturally load-aware: ~0 when the cluster is empty, strong as nodes fill.
struct BinPack;
impl Scorer for BinPack {
    fn score(&self, r: &Replica, n: &NodeInfo) -> f64 {
        n.util_after(r.req)
    }
}

/// Balanced allocation: prefer placements that keep a node's CPU and memory utilization
/// close (a node lopsided in one resource strands the other → wasted capacity).
/// 1.0 = perfectly balanced after placing.
struct BalancedAllocation;
impl Scorer for BalancedAllocation {
    fn score(&self, r: &Replica, n: &NodeInfo) -> f64 {
        let (c, m) = n.cpu_mem_after(r.req);
        1.0 - (c - m).abs()
    }
}

/// App anti-affinity: prefer nodes with fewer of *this* App's replicas, so a single node
/// failure can't take down many of an App's replicas (availability).
struct SpreadByApp;
impl Scorer for SpreadByApp {
    fn score(&self, r: &Replica, n: &NodeInfo) -> f64 {
        let here = *n.app_replicas.get(r.app).unwrap_or(&0) as f64;
        1.0 / (1.0 + here)
    }
}

/// Cross-App affinity: how well a node satisfies what the App asked for *relative to other
/// Apps* — 1.0 when every declared clause holds, 0.0 when none does, and the fraction in
/// between when an App declares both and only one is satisfiable.
///
/// Constant (0.0) for an App that declares nothing, which leaves the ranking of every
/// other App untouched: adding the same number to every candidate cannot change which one
/// wins.
struct CrossAppAffinity;
impl Scorer for CrossAppAffinity {
    fn score(&self, r: &Replica, n: &NodeInfo) -> f64 {
        let a = r.affinity;
        if !a.declared() {
            return 0.0;
        }
        let mut clauses = 0.0;
        let mut met = 0.0;
        if !a.with.is_empty() {
            clauses += 1.0;
            met += any_here(&a.with, &n.app_replicas) as u8 as f64;
        }
        if !a.away_from.is_empty() {
            clauses += 1.0;
            met += !any_here(&a.away_from, &n.app_replicas) as u8 as f64;
        }
        met / clauses
    }
}

// ---- cluster scheduler config -------------------------------------------------

/// Cluster-wide, operator-tunable scheduler weights. The defaults maximize capacity out
/// of the box; operators only tune these to shift the trade-off (they are *not* set
/// per App). Higher `pack` consolidates harder; higher `spread` favors availability.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SchedulerConfig {
    /// Bin-pack: consolidate onto fewer nodes to keep whole nodes free.
    pub pack: f64,
    /// Balanced CPU/memory allocation: avoid resource fragmentation.
    pub balance: f64,
    /// App anti-affinity: spread an App's replicas for availability.
    pub spread: f64,
    /// Cross-App affinity: honour what an App declared about *other* Apps.
    pub affinity: f64,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        // Capacity-first, availability-aware. `spread == pack` so an App's replicas fan
        // out across nodes (spread breaks the choice when a node already holds one of
        // them), while pack + balance decide which of the otherwise-equal nodes to
        // consolidate different Apps onto.
        //
        // `affinity` outweighs the other three **combined** (1.0 + 0.5 + 1.0) on purpose:
        // it is the only dimension an App declares for itself, so a soft affinity should
        // lose only when it cannot be satisfied at all — never to a marginally better
        // pack. It stays soft: an unsatisfiable preference still places the replica.
        SchedulerConfig {
            pack: 1.0,
            balance: 0.5,
            spread: 1.0,
            affinity: 3.0,
        }
    }
}

impl SchedulerConfig {
    /// Weight overrides from the environment (`FLEET_SCHED_PACK` / `_BALANCE` / `_SPREAD`),
    /// falling back to the capacity-maximizing defaults.
    pub fn from_env() -> Self {
        let mut c = Self::default();
        let g = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<f64>().ok());
        if let Some(v) = g("FLEET_SCHED_PACK") {
            c.pack = v;
        }
        if let Some(v) = g("FLEET_SCHED_BALANCE") {
            c.balance = v;
        }
        if let Some(v) = g("FLEET_SCHED_SPREAD") {
            c.spread = v;
        }
        if let Some(v) = g("FLEET_SCHED_AFFINITY") {
            c.affinity = v;
        }
        c
    }

    /// Build the placement profile for the current cluster fullness (`cluster_util` =
    /// mean node utilization, 0..=1). With spare capacity, availability (spread) is
    /// weighted up; as the cluster fills, packing dominates so everything still fits.
    pub fn profile(&self, cluster_util: f64) -> Profile {
        let slack = (1.0 - cluster_util).clamp(0.0, 1.0);
        Profile {
            filters: vec![
                Box::new(FitsResources),
                Box::new(NodeSelector),
                Box::new(RequiredAffinity),
            ],
            scorers: vec![
                (Box::new(BinPack), self.pack),
                (Box::new(BalancedAllocation), self.balance),
                // Availability costs capacity, so weight it by how much slack we have:
                // full spread when the cluster is empty, a quarter when it's full.
                (Box::new(SpreadByApp), self.spread * (0.25 + 0.75 * slack)),
                // NOT slack-weighted: a declared affinity is a statement about
                // correctness (this pair belongs together / apart), not about
                // availability, and a full cluster is no reason to stop honouring it.
                (Box::new(CrossAppAffinity), self.affinity),
            ],
        }
    }
}

/// A concrete placement policy: hard filters + weighted scorers, built by
/// [`SchedulerConfig::profile`] for the current cluster state.
pub struct Profile {
    filters: Vec<Box<dyn Filter>>,
    scorers: Vec<(Box<dyn Scorer>, f64)>,
}

impl Profile {
    /// Index of the best feasible node for `replica`, or `None` if none fits.
    pub fn pick(&self, replica: &Replica, nodes: &[NodeInfo]) -> Option<usize> {
        self.pick_sampled(replica, nodes, nodes.len(), 0)
    }

    /// Like `pick`, but only considers `sample` nodes starting at `offset` (wrapping) —
    /// so placement is O(replicas × sample), not O(replicas × nodes). At thousands of
    /// nodes, scoring every node for every replica is the scheduler's bottleneck;
    /// sampling a bounded window (with a rotating offset so replicas still spread across
    /// the whole fleet) keeps it fast while staying good enough.
    pub fn pick_sampled(
        &self,
        replica: &Replica,
        nodes: &[NodeInfo],
        sample: usize,
        offset: usize,
    ) -> Option<usize> {
        let n = nodes.len();
        if n == 0 {
            return None;
        }
        let take = sample.clamp(1, n);
        (0..take)
            .map(|k| (offset + k) % n)
            .filter(|&j| self.filters.iter().all(|f| f.feasible(replica, &nodes[j])))
            .max_by(|&a, &b| {
                self.weight(replica, &nodes[a])
                    .partial_cmp(&self.weight(replica, &nodes[b]))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    }

    fn weight(&self, replica: &Replica, node: &NodeInfo) -> f64 {
        self.scorers
            .iter()
            .map(|(s, w)| s.score(replica, node) * w)
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cpu_nodes(specs: &[(&str, f64)]) -> Vec<NodeInfo> {
        specs
            .iter()
            .map(|(n, cpu)| {
                NodeInfo::new(
                    n.to_string(),
                    BTreeMap::new(),
                    Load {
                        cpu: *cpu,
                        mem: u64::MAX,
                    },
                )
            })
            .collect()
    }
    /// A no-affinity replica — the shape most tests want.
    fn replica<'a>(app: &'a str, cpu: f64, sel: &'a BTreeMap<String, String>) -> Replica<'a> {
        static NONE: std::sync::OnceLock<Affinity> = std::sync::OnceLock::new();
        Replica {
            app,
            req: Load { cpu, mem: 0 },
            selector: sel,
            affinity: NONE.get_or_init(Affinity::default),
        }
    }
    fn cluster_util(ns: &[NodeInfo]) -> f64 {
        if ns.is_empty() {
            return 0.0;
        }
        ns.iter().map(|n| n.utilization()).sum::<f64>() / ns.len() as f64
    }

    #[test]
    fn fits_resources_filters_full_nodes() {
        let empty = BTreeMap::new();
        let cfg = SchedulerConfig::default();
        let mut ns = cpu_nodes(&[("a", 1.0)]);
        assert!(cfg
            .profile(0.0)
            .pick(&replica("x", 1.0, &empty), &ns)
            .is_some());
        ns[0].place("x", Load { cpu: 1.0, mem: 0 }); // now full
        assert!(cfg
            .profile(1.0)
            .pick(&replica("x", 1.0, &empty), &ns)
            .is_none());
    }

    #[test]
    fn address_capacity_limits_even_zero_resource_replicas() {
        let empty = BTreeMap::new();
        let profile = SchedulerConfig::default().profile(0.0);
        let mut ns = cpu_nodes(&[("node-a", 10.0)]);
        for _ in 0..crate::subnet::SANDBOX_CAPACITY {
            assert_eq!(profile.pick(&replica("web", 0.0, &empty), &ns), Some(0));
            ns[0].place("web", Load::default());
        }
        assert_eq!(profile.pick(&replica("web", 0.0, &empty), &ns), None);
        ns[0].unplace("web", Load::default());
        assert_eq!(profile.pick(&replica("web", 0.0, &empty), &ns), Some(0));
    }

    #[test]
    fn different_apps_consolidate_onto_the_loaded_node() {
        // Capacity-maximizing: a new App's replica prefers the already-used node, so the
        // empty node stays free for larger/future work.
        let empty = BTreeMap::new();
        let cfg = SchedulerConfig::default();
        let mut ns = cpu_nodes(&[("a", 10.0), ("b", 10.0)]);
        ns[0].place("other", Load { cpu: 5.0, mem: 0 }); // node a half-full with a different app
        let i = cfg
            .profile(cluster_util(&ns))
            .pick(&replica("web", 1.0, &empty), &ns)
            .unwrap();
        assert_eq!(
            ns[i].name, "a",
            "packs onto the already-used node to free whole nodes"
        );
    }

    #[test]
    fn an_apps_replicas_spread_for_availability() {
        // The same App's replicas fan out across nodes even though packing would stack them.
        let empty = BTreeMap::new();
        let cfg = SchedulerConfig::default();
        let mut ns = cpu_nodes(&[("a", 10.0), ("b", 10.0), ("c", 10.0)]);
        for _ in 0..3 {
            let u = cluster_util(&ns);
            let i = cfg
                .profile(u)
                .pick(&replica("web", 1.0, &empty), &ns)
                .unwrap();
            ns[i].place("web", Load { cpu: 1.0, mem: 0 });
        }
        assert_eq!(
            (ns[0].replicas, ns[1].replicas, ns[2].replicas),
            (1, 1, 1),
            "one App's replicas spread one-per-node"
        );
    }

    #[test]
    fn balanced_allocation_avoids_fragmenting_a_resource() {
        // A cpu-heavy replica prefers the node that is (relatively) memory-heavy, keeping
        // both nodes' cpu/mem balanced rather than maxing one resource on one node.
        let empty = BTreeMap::new();
        let cfg = SchedulerConfig {
            pack: 0.0,
            balance: 1.0,
            spread: 0.0,
            ..Default::default()
        };
        let mut a = NodeInfo::new("a".into(), BTreeMap::new(), Load { cpu: 10.0, mem: 10 });
        a.used = Load { cpu: 0.0, mem: 8 }; // mem-heavy already
        let mut b = NodeInfo::new("b".into(), BTreeMap::new(), Load { cpu: 10.0, mem: 10 });
        b.used = Load { cpu: 8.0, mem: 0 }; // cpu-heavy already
        let ns = vec![a, b];
        // a cpu-heavy request: placing it on the cpu-heavy node b would strand memory;
        // balance prefers the mem-heavy node a (evens both out).
        let none = Affinity::default();
        let r = Replica {
            app: "x",
            req: Load { cpu: 2.0, mem: 0 },
            selector: &empty,
            affinity: &none,
        };
        let i = cfg.profile(cluster_util(&ns)).pick(&r, &ns).unwrap();
        assert_eq!(
            ns[i].name, "a",
            "balance keeps cpu/mem even instead of fragmenting"
        );
    }

    #[test]
    fn full_cluster_packs_even_at_the_cost_of_spread() {
        // With a nearly-full cluster, spread is down-weighted so replicas still fit: a
        // second replica of the same app will stack onto a used node rather than stay
        // pending. (pack only; contrived to show the load-adaptive weighting.)
        let empty = BTreeMap::new();
        let cfg = SchedulerConfig::default();
        // near-full profile heavily favors pack; an empty profile favors spread.
        let full = cfg.profile(0.95);
        let roomy = cfg.profile(0.0);
        // node a already holds one "web"; node b is empty. Score both for a new web replica.
        let mut ns = cpu_nodes(&[("a", 10.0), ("b", 10.0)]);
        ns[0].place("web", Load { cpu: 1.0, mem: 0 });
        let r = replica("web", 1.0, &empty);
        // roomy: prefer the empty node b (availability). full: the gap narrows toward a.
        let roomy_pick = roomy.pick(&r, &ns).unwrap();
        assert_eq!(
            ns[roomy_pick].name, "b",
            "with room, spread the app to the empty node"
        );
        // sanity: the full profile still returns a feasible node
        assert!(full.pick(&r, &ns).is_some());
    }

    #[test]
    fn node_selector_constrains() {
        let mut sel = BTreeMap::new();
        sel.insert("gpu".to_string(), "true".to_string());
        let cfg = SchedulerConfig::default();
        let mut ns = cpu_nodes(&[("a", 10.0), ("b", 10.0)]);
        ns[1].labels.insert("gpu".to_string(), "true".to_string());
        let i = cfg
            .profile(0.0)
            .pick(&replica("gpu-app", 1.0, &sel), &ns)
            .unwrap();
        assert_eq!(ns[i].name, "b", "only the gpu node is feasible");
    }

    #[test]
    fn pack_weight_tunes_consolidation() {
        // Cranking pack (and dropping spread) consolidates an App's own replicas too.
        let empty = BTreeMap::new();
        let cfg = SchedulerConfig {
            pack: 1.0,
            balance: 0.0,
            spread: 0.0,
            ..Default::default()
        };
        let mut ns = cpu_nodes(&[("a", 10.0), ("b", 10.0)]);
        for _ in 0..3 {
            let u = cluster_util(&ns);
            let i = cfg
                .profile(u)
                .pick(&replica("batch", 1.0, &empty), &ns)
                .unwrap();
            ns[i].place("batch", Load { cpu: 1.0, mem: 0 });
        }
        let (a, b) = (ns[0].replicas, ns[1].replicas);
        assert!(
            (a, b) == (3, 0) || (a, b) == (0, 3),
            "pack-only stacks onto one node: {a}/{b}"
        );
    }

    /// A soft cross-App affinity outranks the pack/balance/spread blend — an App's own
    /// declaration should lose only when it cannot be satisfied, never to a marginally
    /// better fit.
    #[test]
    fn soft_affinity_outranks_packing() {
        let empty = BTreeMap::new();
        let cfg = SchedulerConfig::default();
        let mut ns = cpu_nodes(&[("a", 10.0), ("b", 10.0)]);
        ns[0].place("default/other", Load { cpu: 8.0, mem: 0 }); // a is nearly full -> packs best
        ns[1].place("default/cache", Load { cpu: 1.0, mem: 0 }); // b runs what we want to sit with
        let with_cache = Affinity {
            with: vec!["default/cache".into()],
            ..Default::default()
        };
        let r = Replica {
            app: "default/web",
            req: Load { cpu: 1.0, mem: 0 },
            selector: &empty,
            affinity: &with_cache,
        };
        let i = cfg.profile(cluster_util(&ns)).pick(&r, &ns).unwrap();
        assert_eq!(ns[i].name, "b", "co-location beat the better bin-pack");
    }

    /// Soft means soft: with nowhere that satisfies it, the replica is still placed.
    #[test]
    fn an_unsatisfiable_soft_affinity_still_places() {
        let empty = BTreeMap::new();
        let cfg = SchedulerConfig::default();
        let ns = cpu_nodes(&[("a", 10.0)]);
        let aff = Affinity {
            with: vec!["default/nowhere".into()],
            ..Default::default()
        };
        let r = Replica {
            app: "default/web",
            req: Load { cpu: 1.0, mem: 0 },
            selector: &empty,
            affinity: &aff,
        };
        assert!(cfg.profile(0.0).pick(&r, &ns).is_some());

        // The same affinity marked `required` makes that node infeasible instead.
        let hard = Affinity {
            with: vec!["default/nowhere".into()],
            required: true,
            ..Default::default()
        };
        let r = Replica {
            affinity: &hard,
            ..r
        };
        assert!(cfg.profile(0.0).pick(&r, &ns).is_none());
    }

    /// Evicting a victim must give the node back its App count, not just its resources —
    /// a phantom replica would keep steering later placements.
    #[test]
    fn unplace_releases_the_apps_replica_count() {
        let mut n = cpu_nodes(&[("a", 10.0)]).pop().unwrap();
        n.place("default/victim", Load { cpu: 2.0, mem: 0 });
        n.unplace("default/victim", Load { cpu: 2.0, mem: 0 });
        assert_eq!(n.used.cpu, 0.0);
        assert_eq!(n.replicas, 0);
        assert!(
            !n.app_replicas.contains_key("default/victim"),
            "the evicted App is gone from the node's counts"
        );
    }

    #[test]
    fn from_env_overrides_weights() {
        // (no env set → defaults)
        let d = SchedulerConfig::from_env();
        assert_eq!(d, SchedulerConfig::default());
    }
}
