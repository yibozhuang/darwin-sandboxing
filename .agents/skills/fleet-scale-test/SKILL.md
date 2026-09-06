---
name: fleet-scale-test
description: Run or extend the fleet scale test and reason about scale. Use when running fleet/scaletest, tuning the host to simulate thousands of nodes on one machine, interpreting scale results, or checking that a change preserves the scale-model invariants (object count scales with nodes not sandboxes, heartbeats off Raft, leader-gated controllers, sampled scheduling).
compatibility: macOS. Large runs need sudo to widen ephemeral ports + raise fd limits.
---

<!-- SPDX-License-Identifier: MIT -->

# fleet scale test

`fleet/scaletest` stands up a real HA control plane (real `fleet server --raft` processes),
ramps thousands of **mock** agents into it (each a real `fleet_agent` reconcile loop with its
own connections), deploys apps, and runs a day-2 gauntlet (drain, scale, node failure/recovery)
— asserting the control plane keeps scheduling. It's proven to **5000 nodes on one machine**.

Phases 1–4 are the scale/soak run. Phases 5 and 6 are the **data-recovery drills**, and they
are deliberately mirror images:

| | Phase 5 — disaster recovery | Phase 6 — migration |
|---|---|---|
| Order | destroy first, restore into the wreckage | verify first, retire the source last |
| Target | a rebuild of the cluster the snapshot came from | an independent cluster **already running with its own nodes** |
| Nodes | restored (they are supposed to come back) | skipped (`--migrate`) — they describe machines that didn't come along |
| Source | gone | still serving, and asserted unchanged afterwards |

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

## The recovery drills (phases 5–6)

Both drive the **real `fleet` binary** (`client::restore_via_cli`), not a reimplementation
over HTTP. The drill used to reimplement restore, and the copy and the CLI independently grew
the same bug — silently dropping an object whose kind the client couldn't resolve. If it isn't
the shipped command, it isn't the thing operators run.

Two pieces make the drills mean something:

- **`corpus.rs`** seeds one object of *every* kind into the `migration` namespace, including a
  `ResourceDefinition` **and an instance of it**. The ramp alone only ever produces Node and
  App, so before this every other kind was untested by the drills. The corpus App has
  `replicas: 0` on purpose — a mock agent has no Secure Enclave, so a replica mounting a Secret
  would sit pending forever and skew the convergence checks.
- **`verify.rs`** compares source and target **object by object, field by field**. A per-kind
  count is satisfied by any object of the right kind, so it cannot see a mutated spec or a
  dropped status field. What is *not* compared lives in `is_reconciled` — status a controller
  legitimately re-derives in the target (App placement, Node liveness, Secret holders, Volume
  attachments, Service endpoints). Everything else must match exactly, notably
  `Network.status.cidr`, which is why status can't be exempted wholesale.

When you add a **kind**, add it to the corpus — otherwise the drills silently stop covering the
data model. When you add controller-owned **status**, add it to `is_reconciled` or the drill
will report convergence as data loss.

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
