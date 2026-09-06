// SPDX-License-Identifier: MIT

//! What a sandbox is actually consuming, as opposed to what its App asked for.
//!
//! Everything else in fleet reasons about *requests*: an App's `resources` are what the
//! scheduler reserves, and a cluster where no App declares any is a cluster where every
//! committed figure is zero no matter how busy the machines are. This module measures the
//! other thing — the CPU and memory the sandboxes on this node are using right now.
//!
//! **Measured over the process group, not the leader.** A sandbox is a tree: dsbx puts the
//! child in its own process group and the workload forks freely inside it. Sampling only
//! the leader would report a shell at 0% while its children saturate the machine.
//! `dsbx::sys::group_stats` walks the group, which is the same accounting dsbx itself
//! enforces CPU caps with — so the number here and the number the runtime acts on cannot
//! disagree.
//!
//! **CPU is a rate, so it needs two samples.** `proc_pid_rusage` reports cumulative CPU
//! time; a percentage is the delta over the wall-clock delta between samples. The first
//! sample of a sandbox therefore has no percentage to report, and says so (`None`) rather
//! than claiming zero — a freshly-started sandbox pegging a core is exactly when a wrong
//! zero is most misleading.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

/// One sandbox's current consumption.
#[derive(Debug, Clone, Copy, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SandboxUsage {
    /// Percent of ONE core (so 250.0 = two and a half cores busy), or `None` until a
    /// second sample exists to measure a rate against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f64>,
    /// Summed physical footprint across the process group, in bytes.
    pub memory_bytes: u64,
    /// Live processes in the group — a workload that is forking hard shows up here.
    pub processes: u32,
}

/// Samples sandboxes, remembering the previous CPU counter so it can report a rate.
///
/// One of these lives for the life of the agent: the memory it holds is bounded by the
/// number of sandboxes on the node, and entries for sandboxes that have gone are dropped
/// on the next pass rather than accumulating.
#[derive(Default)]
pub struct Sampler {
    previous: Mutex<HashMap<String, (u64, Instant)>>,
}

/// A sandbox to sample: its name and the pid dsbx recorded, which is also its pgid.
pub struct Target {
    pub name: String,
    pub pid: i32,
}

impl Sampler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sample every target, returning what each is using now.
    ///
    /// Takes the group stats through `stats`, so the arithmetic — which is the part worth
    /// testing — can be exercised without real processes.
    pub fn sample_with(
        &self,
        targets: &[Target],
        now: Instant,
        stats: impl Fn(i32) -> (u64, u64, usize),
    ) -> std::collections::BTreeMap<String, SandboxUsage> {
        let mut previous = self.previous.lock().unwrap();
        let mut out = std::collections::BTreeMap::new();

        for t in targets {
            let (memory_bytes, cpu_ns, processes) = stats(t.pid);
            // A vanished tree reports zero processes; skip it rather than publish an
            // entry for a sandbox that is no longer there.
            if processes == 0 {
                previous.remove(&t.name);
                continue;
            }

            let cpu_percent = previous.get(&t.name).and_then(|(prev_ns, prev_at)| {
                let elapsed = now.saturating_duration_since(*prev_at).as_nanos();
                // Guard both directions: no elapsed time means no rate to compute, and a
                // counter that went BACKWARDS means the pids were recycled (the sandbox
                // restarted under the same name), where a delta would be nonsense.
                if elapsed == 0 || cpu_ns < *prev_ns {
                    return None;
                }
                let busy = (cpu_ns - *prev_ns) as f64;
                Some((busy / elapsed as f64) * 100.0)
            });

            previous.insert(t.name.clone(), (cpu_ns, now));
            out.insert(
                t.name.clone(),
                SandboxUsage {
                    cpu_percent,
                    memory_bytes,
                    processes: processes as u32,
                },
            );
        }

        // Forget sandboxes that are no longer running, so a node that has churned through
        // many replicas does not carry their counters forever.
        let live: std::collections::HashSet<&str> =
            targets.iter().map(|t| t.name.as_str()).collect();
        previous.retain(|name, _| live.contains(name.as_str()));

        out
    }

    /// Sample against the real kernel counters.
    pub fn sample(&self, targets: &[Target]) -> std::collections::BTreeMap<String, SandboxUsage> {
        self.sample_with(targets, Instant::now(), dsbx::sys::group_stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn targets(names: &[(&str, i32)]) -> Vec<Target> {
        names
            .iter()
            .map(|(n, p)| Target {
                name: (*n).to_string(),
                pid: *p,
            })
            .collect()
    }

    /// CPU is cumulative, so the first sight of a sandbox has no rate to report. Saying
    /// "0%" there would be a lie precisely when it matters — a just-started replica
    /// saturating a core reads as idle.
    #[test]
    fn the_first_sample_reports_memory_but_not_a_cpu_rate() {
        let s = Sampler::new();
        let now = Instant::now();
        let got = s.sample_with(&targets(&[("web-0", 100)]), now, |_| {
            (4096, 1_000_000_000, 3)
        });

        let u = &got["web-0"];
        assert_eq!(u.cpu_percent, None);
        assert_eq!(u.memory_bytes, 4096);
        assert_eq!(u.processes, 3);
    }

    /// One core fully busy for the whole interval is 100%.
    #[test]
    fn a_fully_busy_core_reads_as_one_hundred_percent() {
        let s = Sampler::new();
        let t0 = Instant::now();
        s.sample_with(&targets(&[("web-0", 100)]), t0, |_| (0, 0, 1));
        // One second of wall clock, one second of CPU.
        let got = s.sample_with(
            &targets(&[("web-0", 100)]),
            t0 + Duration::from_secs(1),
            |_| (0, 1_000_000_000, 1),
        );
        assert_eq!(got["web-0"].cpu_percent.unwrap().round(), 100.0);
    }

    /// A multi-process tree can exceed one core, and the figure must not be clamped —
    /// "250%" is the useful answer on a machine with more than two cores.
    #[test]
    fn a_tree_busier_than_one_core_exceeds_one_hundred_percent() {
        let s = Sampler::new();
        let t0 = Instant::now();
        s.sample_with(&targets(&[("web-0", 100)]), t0, |_| (0, 0, 4));
        let got = s.sample_with(
            &targets(&[("web-0", 100)]),
            t0 + Duration::from_secs(1),
            |_| (0, 2_500_000_000, 4),
        );
        assert_eq!(got["web-0"].cpu_percent.unwrap().round(), 250.0);
    }

    /// A sandbox restarted under the same name gets fresh pids and a counter that starts
    /// over. A delta across that is meaningless, so no rate is reported for that tick.
    #[test]
    fn a_counter_that_went_backwards_reports_no_rate() {
        let s = Sampler::new();
        let t0 = Instant::now();
        s.sample_with(&targets(&[("web-0", 100)]), t0, |_| (0, 9_000_000_000, 1));
        let got = s.sample_with(
            &targets(&[("web-0", 100)]),
            t0 + Duration::from_secs(1),
            |_| (0, 5, 1),
        );
        assert_eq!(got["web-0"].cpu_percent, None);
    }

    /// A tree that has gone is omitted, not reported as an idle sandbox.
    #[test]
    fn a_vanished_tree_is_omitted() {
        let s = Sampler::new();
        let got = s.sample_with(&targets(&[("web-0", 100)]), Instant::now(), |_| (0, 0, 0));
        assert!(got.is_empty());
    }

    /// The remembered counters are bounded by what is running: a node that has churned
    /// through many replicas must not carry their state forever.
    #[test]
    fn counters_for_departed_sandboxes_are_forgotten() {
        let s = Sampler::new();
        let now = Instant::now();
        let many: Vec<(&str, i32)> = vec![("a-0", 1), ("b-0", 2), ("c-0", 3)];
        s.sample_with(&targets(&many), now, |_| (1, 1, 1));
        assert_eq!(s.previous.lock().unwrap().len(), 3);

        s.sample_with(&targets(&[("a-0", 1)]), now, |_| (1, 1, 1));
        assert_eq!(s.previous.lock().unwrap().len(), 1);
    }

    /// Two samples taken at the same instant have no interval to divide by.
    #[test]
    fn no_elapsed_time_yields_no_rate() {
        let s = Sampler::new();
        let now = Instant::now();
        s.sample_with(&targets(&[("web-0", 100)]), now, |_| (0, 0, 1));
        let got = s.sample_with(&targets(&[("web-0", 100)]), now, |_| (0, 500, 1));
        assert_eq!(got["web-0"].cpu_percent, None);
    }
}
