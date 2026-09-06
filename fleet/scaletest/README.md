<!-- SPDX-License-Identifier: MIT -->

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
  not sandboxes, and scheduling/rescheduling under churn.

## Resources + host tuning (important for large runs)

Each simulated node holds its own connections (one to a read replica, one to the leader
for heartbeats). On one machine you must widen two OS limits or you'll hit
`Can't assign requested address` (client ephemeral-port exhaustion) and `Too many open files`:

```sh
# file descriptors (this shell)
ulimit -n 65535

# ephemeral port range + fast TIME_WAIT recycling (macOS; needs sudo, system-wide)
sudo sysctl -w net.inet.ip.portrange.first=5000
sudo sysctl -w net.inet.ip.portrange.hifirst=5000
sudo sysctl -w net.inet.tcp.msl=1000
```

RAM is a few hundred MB at 5K. Reduce `--nodes` (or raise `--resync` to lower heartbeat
rate) if your machine is constrained; the invariants hold at any size. These are the same
limits you'd raise on a real high-connection server — the tool just hits them from one box.
