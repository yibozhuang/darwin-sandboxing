//! Pluggable placement: **Filter → Score → Pick**. Every placement decision filters
//! nodes to the feasible ones (hard constraints), scores each feasible node (soft,
//! weighted preferences), and picks the highest. A *strategy* is a named [`Profile`]
//! bundling filters + weighted scorers; an App selects one via `spec.strategy`.
//!
//! Extending it:
//!
//! - a scoring algorithm → `impl Scorer` and reference it in a profile;
//! - a hard constraint (labels, GPU, zones) → `impl Filter`;
//! - a strategy → add a `Profile` in [`profile`].
//!
//! Nothing else in the scheduler changes — the loop just calls [`Profile::pick`].

use std::collections::BTreeMap;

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

    fn cpu_util(&self) -> f64 {
        util(self.used.cpu, self.cap.cpu)
    }
    fn mem_util(&self) -> f64 {
        util(self.used.mem as f64, self.cap.mem as f64)
    }
    /// Dominant resource utilization, 0.0..=1.0.
    fn util(&self) -> f64 {
        self.cpu_util().max(self.mem_util())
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
    pub app: &'a str,
    pub req: Load,
    /// Node label selector (all must match); empty = no constraint.
    pub selector: &'a BTreeMap<String, String>,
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
        node.used.cpu + replica.req.cpu <= node.cap.cpu
            && node.used.mem.saturating_add(replica.req.mem) <= node.cap.mem
    }
}

/// The node's labels must satisfy the App's node selector.
struct NodeSelector;
impl Filter for NodeSelector {
    fn feasible(&self, replica: &Replica, node: &NodeInfo) -> bool {
        replica.selector
            .iter()
            .all(|(k, v)| node.labels.get(k).is_some_and(|nv| nv == v))
    }
}

// ---- built-in scorers ---------------------------------------------------------

/// Balance/spread: prefer the least-utilized node.
struct LeastAllocated;
impl Scorer for LeastAllocated {
    fn score(&self, _: &Replica, node: &NodeInfo) -> f64 {
        1.0 - node.util()
    }
}

/// Bin-pack: prefer the most-utilized node (that still fits).
struct MostAllocated;
impl Scorer for MostAllocated {
    fn score(&self, _: &Replica, node: &NodeInfo) -> f64 {
        node.util()
    }
}

/// Anti-affinity across an App's own replicas: prefer nodes with fewer of them.
struct SpreadByApp;
impl Scorer for SpreadByApp {
    fn score(&self, replica: &Replica, node: &NodeInfo) -> f64 {
        let here = *node.app_replicas.get(replica.app).unwrap_or(&0) as f64;
        1.0 / (1.0 + here)
    }
}

// ---- profiles -----------------------------------------------------------------

/// A named strategy: hard filters + weighted scorers.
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
    /// the whole fleet) keeps it fast while staying good enough. Kubernetes'
    /// percentageOfNodesToScore does the same.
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
        self.scorers.iter().map(|(s, w)| s.score(replica, node) * w).sum()
    }
}

/// The profile for a strategy name. Unknown/empty → `spread` (the default).
pub fn profile(strategy: &str) -> Profile {
    match strategy {
        // Pack tightly onto the fewest nodes (cost efficiency).
        "binpack" => Profile {
            filters: vec![Box::new(FitsResources), Box::new(NodeSelector)],
            scorers: vec![(Box::new(MostAllocated), 1.0)],
        },
        // Balance load + spread an App's replicas (availability). Default.
        _ => Profile {
            filters: vec![Box::new(FitsResources), Box::new(NodeSelector)],
            scorers: vec![(Box::new(LeastAllocated), 1.0), (Box::new(SpreadByApp), 1.0)],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nodes(specs: &[(&str, f64)]) -> Vec<NodeInfo> {
        specs
            .iter()
            .map(|(n, cpu)| NodeInfo::new(n.to_string(), BTreeMap::new(), Load { cpu: *cpu, mem: u64::MAX }))
            .collect()
    }
    fn replica<'a>(app: &'a str, cpu: f64, sel: &'a BTreeMap<String, String>) -> Replica<'a> {
        Replica { app, req: Load { cpu, mem: 0 }, selector: sel }
    }

    #[test]
    fn fits_resources_filters_full_nodes() {
        let empty = BTreeMap::new();
        let mut ns = nodes(&[("a", 1.0)]);
        assert!(profile("spread").pick(&replica("x", 1.0, &empty), &ns).is_some());
        ns[0].place("x", Load { cpu: 1.0, mem: 0 }); // now full
        assert!(profile("spread").pick(&replica("x", 1.0, &empty), &ns).is_none());
    }

    #[test]
    fn binpack_fills_one_node_spread_balances() {
        let empty = BTreeMap::new();
        // spread: two equal replicas should land on different nodes
        let mut ns = nodes(&[("a", 10.0), ("b", 10.0)]);
        for _ in 0..2 {
            let i = profile("spread").pick(&replica("web", 1.0, &empty), &ns).unwrap();
            ns[i].place("web", Load { cpu: 1.0, mem: 0 });
        }
        assert_eq!((ns[0].replicas, ns[1].replicas), (1, 1), "spread balances");

        // binpack: both should pile onto the same node
        let mut nb = nodes(&[("a", 10.0), ("b", 10.0)]);
        for _ in 0..2 {
            let i = profile("binpack").pick(&replica("web", 1.0, &empty), &nb).unwrap();
            nb[i].place("web", Load { cpu: 1.0, mem: 0 });
        }
        assert!(
            (nb[0].replicas, nb[1].replicas) == (2, 0) || (nb[0].replicas, nb[1].replicas) == (0, 2),
            "binpack packs onto one node, got {:?}",
            (nb[0].replicas, nb[1].replicas)
        );
    }

    #[test]
    fn node_selector_constrains() {
        let mut sel = BTreeMap::new();
        sel.insert("gpu".to_string(), "true".to_string());
        let mut ns = nodes(&[("a", 10.0), ("b", 10.0)]);
        ns[1].labels.insert("gpu".to_string(), "true".to_string());
        // only node b matches the selector
        let i = profile("spread").pick(&replica("mlx", 1.0, &sel), &ns).unwrap();
        assert_eq!(ns[i].name, "b");
    }
}
