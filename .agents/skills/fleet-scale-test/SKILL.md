---
name: fleet-scale-test
description: Run or extend the fleet scale test and reason about scale. Use when running fleet/scaletest, tuning the host to simulate thousands of nodes on one machine, interpreting scale results, or checking that a change preserves the scale-model invariants (object count scales with nodes not sandboxes, heartbeats off Raft, leader-gated controllers, sampled scheduling).
compatibility: macOS. Large runs need sudo to widen ephemeral ports + raise fd limits.
---

# fleet scale test

`fleet/scaletest` stands up a real HA control plane (real `fleet server --raft` processes),
ramps thousands of **mock** agents into it (each a real `fleet_agent` reconcile loop with its
own connections), deploys apps, and runs a day-2 gauntlet (drain, scale, node failure/recovery)
— asserting the control plane keeps scheduling. It's proven to **5000 nodes on one machine**.

## Run it

```sh
cargo build -p fleet -p fleet-scaletest --release
ulimit -n 120000
sudo sysctl -w net.inet.ip.portrange.first=5000 net.inet.ip.portrange.hifirst=5000  # ~60k ephemeral ports
sudo sysctl -w net.inet.tcp.msl=1000                                                 # fast TIME_WAIT recycle
./target/release/fleet-scaletest --nodes 5000 --apps 50 --replicas 20 \
    --cp-nodes 3 --cp-learners 2 --resync 30
```

Key flags: `--nodes`, `--apps`/`--replicas`, `--cp-nodes` (voters) / `--cp-learners` (non-voting
read replicas), `--resync` (agent reconcile/heartbeat interval), `--drain-pct`/`--churn-pct`.

## Reading results / tuning

- 5K nodes ≈ **10K client sockets** from one process — without the sysctl/ulimit tuning you hit
  `Can't assign requested address` (ephemeral-port exhaustion) or `Too many open files`.
- On one box the limit is **host CPU**, not the CP design: the mock agents + the multi-process CP
  share cores. If a write-heavy op (large scale-up) stalls, **raise `--resync`** so agents poll
  less and the CP gets CPU. Compare `fleet server` vs `fleet-scaletest` CPU in `ps` to see which
  side is saturated.

## Invariants a change must not break (the "scale model")

- **Raft object count scales with nodes + apps, never sandboxes.** An App's placement is one
  compact map in its status — never one object per replica. Adding a per-sandbox durable object
  breaks 5K×100.
- **Heartbeats never touch Raft** (in-memory `Liveness`); the durable Node is written only on
  ready-state changes, not per tick or per sandbox-count change.
- **Controllers are leader-gated**; the scheduler **samples** a bounded node window per replica
  (not O(replicas×nodes)); image-log/state-machine persistence is O(1)/append, not O(n²).

The tool is the guardrail: it has repeatedly caught real regressions (O(n²) persistence,
election churn, scheduler blow-up). If you change the CP write path or the scheduler, re-run it.
