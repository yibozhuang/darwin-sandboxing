<!-- SPDX-License-Identifier: MIT -->

# fleet design

**fleet** is an orchestrator for running sandboxed processes (dsbx/keg) across a large
fleet of bare-metal **macOS** machines — a control plane + node agent, all pure Rust,
built to reach **5000 nodes × 100+ sandboxes each** with simple UX and no plugin soup.

## One binary, three modes

The same `fleet` binary is the whole system; only the flags differ:

| Mode | Command | Role |
|---|---|---|
| **Control plane** | `fleet server` | apiserver + scheduler + controllers + Raft store |
| **Node agent** | `fleet agent` | runs sandboxes on one node, reports status |
| **Client** | `fleet` | `apply` / `get` / `logs` / `scale` … against the API |

`fleet server --agent` runs both on one Mac (instant local dev); HA is `fleet server`
on 3–5 nodes (Raft) plus N agents. Everything speaks **HTTP/REST + SSE** (axum on the
server, a small HTTP client in the agent/CLI) — no gRPC, no external database.

## Everything is a resource

There is one generic, versioned object envelope; every kind — built-in or user-defined —
shares the same storage, watch, and REST surface:

```yaml
kind: App
metadata: { name: web, namespace: default, labels: {...}, resourceVersion: <n> }
spec:   { ... }   # desired  — user-owned
status: { ... }   # observed — system-owned
```

- **Built-in kinds:** `Node`, `App`, `Service`, `Network`, `NetworkPolicy`, `Ingress`,
  `Volume`, `Namespace`, `Event`, `ResourceDefinition`, … (a Rust type + a registration).
- **Runtime kinds (CRD analog):** POST a `ResourceDefinition` (name + JSON schema) and the
  apiserver immediately serves generic CRUD + watch for it — no recompile.
- **`resourceVersion` = the Raft log index** (monotonic, cluster-wide). It drives *watches*
  (stream every change to a kind since version N) and *optimistic concurrency*
  (compare-and-set on write).

## Control plane (`fleet server`)

A few in-process loops, not microservices:

- **Raft store** (openraft) — the state machine maps `(kind, ns, name) → object`; the log
  + snapshots persist to disk (append-only log, debounced snapshot). The leader serves
  writes; followers + non-voting **learners** serve reads/watches, so reads scale without
  enlarging the write quorum.
- **apiserver** (axum) — generic REST for every kind + an SSE watch stream; `/metrics`,
  `/healthz`, `/raft/*`.
- **Controllers** — small reconcile loops: scheduler (place App replicas), service
  (endpoints), volume (data lifecycle), network + subnet (IPAM), namespace, event-sweep,
  crd, DNS. They **run only on the Raft leader** (a supervisor starts/stops them on
  failover), so an N-node control plane does 1× the work, not N×.
- **Liveness** — an in-memory heartbeat tracker the scheduler reads (see Scale model).

## Node agent (`fleet agent`)

The agent is authoritative for its node: the control plane says *what* should run; the
agent decides *how*, self-heals, and reports reality — and keeps running if the control
plane is briefly unreachable.

- **Register + heartbeat.** Reports capacity/labels once; then sends a cheap heartbeat on
  a fast timer (kept **decoupled** from the reconcile interval, so it stays well under the
  liveness lease no matter how often it reconciles).
- **Reconcile loop.** Reacts to desired-state changes (watch) + a resync tick; runs each
  assigned replica via **keg's engine over dsbx** (fork+exec of the `dsbx` binary, which
  double-forks so sandboxes outlive the agent), pulls/unpacks images, and self-heals.
- **Networking.** Owns its node's per-sandbox IPs, the overlay tunnel, `pf` policy, and the
  scoped DNS resolver — see **[networking.md](networking.md)**.

## Volumes (stateful Apps)

`AppSpec.volumes` gives each replica a stable node-local host dir
(`$FLEET_VOLUME_ROOT/<ns>~<app>-<replica>/<name>` — **namespaced**, so same-named Apps
in different namespaces never share a directory), shared read+write into the sandbox
and exposed via `FLEET_VOLUME_<NAME>` env. Volume names are validated path-safe at
admission (they become directory components). The **volume controller** materializes
the lifecycle record: **one `Volume` object per (App, volume name)** — never per
replica (the scale model) — named `<app>.<volume>` (an injective encoding, so two Apps
can't collide onto one record) with the per-replica placement as one compact
`status.attachments` map. `spec.type` is the extension seam for future backends;
`"local"` is the only implemented type.

A mount's `source` says what backs it. `managed` (the default) is the fleet-owned dir
above. `hostPath` shares an **existing** node path instead — a daemon socket, an
operator-managed data dir — which fleet never creates, owns, GCs or reclaims (so it
carries no reclaim policy and gets no `Volume` record), optionally `readOnly`. Because
it names a location outside fleet's control it is gated on **both** sides: rejected
from a namespace-scoped token (a tenant granting itself a node path is privilege
escalation), and refused by the agent unless the path is on that node's own
`--host-path-allow` list (empty by default, `..` refused outright). The node's list is
authoritative, so what a machine exposes never depends on the control plane or a
manifest being trustworthy.

Lifecycle: App exists → `Bound`. App deleted → the object is deleted
(reclaim `delete`, the default) or kept as `Released` (reclaim `retain`) until an
explicit `fleet delete volume`; recreating the App rebinds a Released volume to its
old data. Editing a volume out of a live App's spec always Releases (a manifest edit
never destroys data). Scale-down and reschedule never delete data.

Node cleanup is **level-triggered, not orchestrated**: at provision time the agent
drops an ownership marker (`.fleet-volumes.json`) recording the owner (namespace + app)
and each volume's reclaim policy, so the **node enforces `retain` on its own** — a
controller failover can't cause retained data to be deleted. Each reconcile the agent
reclaims a *marked* volume dir (keyed by namespace+app+volume) once no live App and no
Volume object cover it; a `retain` volume is kept until the agent has *confirmed* its
Volume object existed and then saw it deleted (an unconfirmed object means the
controller is merely lagging). **Unmarked dirs are never touched** — only
fleet-provisioned dirs are managed. The whole pass is gated on a cheap local signal (a
volume-declaring replica here, or a non-empty root) so volume-free nodes pay nothing,
and skipped if the Volume list can't be fetched. No finalizers, no tombstones, nothing
per-tick in Raft — an offline node converges when it returns.

## Scale model (the load-bearing invariant)

> Target: 5000 nodes × 100+ sandboxes ≈ **500K sandboxes** — far beyond what a naive
> one-object-per-sandbox design can hold, since a Raft KV bottlenecks on object count and
> write rate. (Code comments call this the **scale model**.)

Three rules make it fit:

1. **Desired vs. observed split.** Desired state (specs) is small + low-churn → lives in
   Raft. Observed state (status, metrics, logs) is huge + high-churn → streamed from
   agents and held in memory, **never written per-tick to Raft.** This is the single most
   important decision.
2. **Object count scales with nodes + apps, never sandboxes.** Raft holds Apps, Nodes,
   Services, Networks — and each App's replica placement as **one compact map in its
   status** (`replica → node`), not one object per replica. The agent owns per-sandbox
   identity. → tens of thousands of objects at 5K nodes, not hundreds of thousands.
3. **Three tiers of state:**
   - **Desired** → Raft (durable, consistent, low write rate).
   - **Liveness / coarse status** → in-memory on each control-plane replica, rebuilt from
     agent heartbeats. Heartbeats **never touch Raft** — only a *transition* (node down →
     reschedule) writes. At 5K nodes this is the difference between thousands of
     Raft/disk writes per second and zero.
   - **Metrics / logs** → not in the control plane at all: Prometheus *pulls* per-node
     metrics from each agent's own `/metrics`; logs stream on demand.

**Measured utilization is tier 2, deliberately.** Each agent samples the process group
behind every sandbox it runs and reports CPU/memory on its heartbeat; the control plane
holds it in memory and folds it into a Node's `status.used` and an App's `status.usage`
**on read**. Writing it would be one write per sandbox per tick — at 500K sandboxes the
exact thing rule 1 exists to prevent — and it buys nothing: the number is stale within
seconds, and a restarted control plane re-learns it in one heartbeat interval. This is
also what keeps it honest against *reserved* capacity, which is a scheduler commitment
that lives in Raft and can be zero on a fully loaded cluster. See
[api.md → Measured utilization](api.md#measured-utilization).

The write path is single-leader (low rate → fine); if ever exceeded, shard node ownership
across Raft groups. This model is exercised end-to-end by `fleet/scaletest`, which drives
a real HA control plane to **5000 nodes on one machine**.

## Scheduling

Placement is decided **holistically for the whole cluster** (not per App): best-fit
bin-pack + resource-balance + app-anti-affinity, weighted for current cluster load to
maximize usable capacity while keeping apps available. Tunable cluster-wide via
`FLEET_SCHED_*`; an App only controls *where* it's eligible (node-label selector,
cross-App `affinity`) and its priority (+ preemption). See
[api.md → Scheduling policy](api.md).

Nodes count replicas per App by a **namespace-qualified** key, so two tenants that use the
same App name neither spread against each other nor can steer one another's placement by
naming it in an `affinity`.

## Rolling updates

Changing an App's spec rolls its replicas, and **the control plane decides which ones may
go down** — the scheduler republishes `status.rolling` each pass and the agents execute it.
The budget (`max_unavailable`, `max_surge`, `canary`) is a property of the App across the
whole cluster, and a node can only see its own share of it: three nodes each spending "one
unavailable" independently is three replicas down at once. This is also why it lives in the
scheduler rather than a controller of its own — the scheduler is the single writer of App
status, and `max_surge` is a *placement* decision (extra replicas at the indices just past
`replicas`, withdrawn when the roll ends).

The inputs are tier-2 observed state, per rule 1: each agent reports which of its replicas
are running the current spec and which an outdated one (only a node can tell — the
fingerprint a replica rolls on is built from what that node resolved for it), on the same
heartbeat as readiness, in memory, never in Raft.

## Security & tenancy

- **mTLS** on every hop (`fleet gen-certs`; CA + server/client certs, rustls — no openssl).
- **Per-node identity.** Every node holds its own short-lived (90d, auto-renewed at
  half-life), CA-signed certificate — not a credential shared across the fleet. It's issued
  only once an operator mints that node a one-time join ticket (`fleet join-ticket --node
  <name>`); the certificate's Common Name is assigned by the control plane from the
  identity it authenticated, never from the CSR. A node may then act only as itself: it can
  report its own status but is refused another's, and the control plane's proxied
  `fleet logs`/`fleet exec` calls into a node's own endpoint are mTLS too, restricted to
  the control plane's identity specifically. See `fleet_server::{csr,jointicket,tls}` and
  `fleet::nodecert`.
- **RBAC** — admin tokens mutate, viewer tokens are read-only; bearer token → role.
- Sandboxes stay confined by **dsbx** (Seatbelt + UID drop + rlimits); the orchestrator
  adds network policy + namespace tenancy on top.
- **Trust boundary:** shared-kernel, *container-grade* multi-tenancy (fine for multi-team /
  multi-workload within one org) — **not** VM-grade isolation for mutually-hostile tenants.
  macOS has no cgroups, so resource isolation is monitor-and-signal (soft), mitigated by
  per-namespace quotas at admission.

## Failure behavior

- **Node down** — its lease lapses; the scheduler reschedules its replicas onto live nodes.
- **Leader loss** — Raft re-elects; controllers restart on the new leader.
- **Agent restart** — sandboxes survive (detached supervisors); the agent re-derives its
  networking from the control plane.
