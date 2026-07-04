# fleet-scaletest

A scale + soak test for the **control plane**. It stands up an HA (Raft) control plane,
ramps thousands of mock `fleet-agent`s into it, deploys apps across them, and runs a
day-2 operations gauntlet (drain, scale, node failure/recovery) — asserting at each step
that the control plane keeps scheduling and the fleet stays consistent.

The runtime is **mocked**: "running an app" is a no-op, so we assert on placement +
reported status, not real processes. That isolates the thing under test — can the
control plane register, schedule, and manage a large fleet?

## Run it

```sh
cargo build -p fleet -p fleet-scaletest --release   # the CP runs the real fleet binary
ulimit -n 65535                                      # each agent holds a few connections

./target/release/fleet-scaletest --nodes 5000 --apps 50 --replicas 20
```

Key flags (all optional):

| Flag | Default | Meaning |
|---|---|---|
| `--nodes` | 5000 | mock agents to ramp in |
| `--apps` / `--replicas` | 50 / 20 | apps to deploy, replicas each |
| `--cp-nodes` | 3 | control-plane members (1 = single, 3 = HA) |
| `--ramp-batch` / `--ramp-delay-ms` | 250 / 150 | agents per ramp batch, pause between |
| `--resync` | 3 | agent reconcile/heartbeat interval (s) |
| `--drain-pct` / `--churn-pct` | 10 / 10 | fraction of nodes to drain / fail+recover |
| `--fleet-bin` | auto | path to the `fleet` binary (defaults next to this one) |

## What it does (phases)

1. **Bootstrap** — spawn `--cp-nodes` real `fleet server --raft` processes and join them
   (the actual `--join` flow); wait for a leader + full membership.
2. **Ramp agents** — start `--nodes` in-process agents in batches; each registers a Node
   and runs a real reconcile loop. Wait until the control plane reports them all ready.
3. **Deploy** — create the apps; wait until every replica is scheduled + reported running.
4. **Operations** —
   - **drain** a fraction of nodes → assert their replicas reschedule onto the rest;
   - **scale** every app up then down → assert the fleet converges both ways;
   - **churn** (kill a fraction of agents) → assert the control plane marks them NotReady
     after the lease lapses and reschedules their work, then **recover** them.
5. **Report** — control-plane `/metrics` snapshot at each milestone (ready nodes, apps,
   replicas placed/pending, HTTP volume).

It exits non-zero if any invariant fails (nodes didn't register, replicas didn't place
or reschedule, scaling didn't converge).

## Design notes

- **Agents are in-process, poll-only.** A real agent watches the API over SSE (a thread +
  persistent connection each) — fine for one machine, prohibitive for thousands. The
  agents here use `RemoteStore::polling` (reconcile on the resync tick, no watch thread),
  so one process can host a large fleet while still exercising the real reconcile loop,
  mock runtime, heartbeat, and status reporting — i.e. genuine control-plane load.
- **The control plane is the real binary.** We spawn actual `fleet server` processes and
  Raft, so we test the shipping code path, not a stub.
- **This tests the control plane, not agent internals** (those have their own tests). The
  point is scale: heartbeats off the durable store, object count that scales with nodes
  not sandboxes (DESIGN §14), and scheduling/rescheduling under churn.

## What it has found (and we fixed)

The tool earns its keep by surfacing real control-plane scaling bugs a small cluster
never hits:

- **Two O(n²) persistence costs.** The Raft state machine re-serialized the *entire*
  state on every write, and the log store rewrote the *entire* log on every append —
  so a burst of node registrations was quadratic and pinned the leader at one core.
  Fixed: the state-machine checkpoint is debounced (the log recovers writes between
  checkpoints), and the log is now append-only.
- **Day-2 ops raced controllers.** `drain`/`scale` did a GET-then-PUT that conflicted
  (409) with the scheduler's concurrent status updates under load. Fixed: retry on
  conflict.
- **Reads concentrated on the leader.** Pointing every agent at the leader made it the
  sole read endpoint. The design answer — **learner replicas** (`fleet server --join
  --learner`) plus spreading agent reads across members — is what this tool exercises.

After these fixes a 2000-node ramp went from *stalling around 600 registered* to
**2000 ready in ~1.5s**, with the leader parallelizing across cores.

## Resources

Roughly `nodes` × a few file descriptors/connections and a few hundred MB of RAM at 5K.
Bump `ulimit -n` before large runs. Reduce `--nodes` (or raise `--resync`) if your
machine is constrained; the invariants hold at any size.
