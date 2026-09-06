<!-- SPDX-License-Identifier: MIT -->

# fleet REST API

The control plane serves one uniform REST surface over every resource kind. The machine-
readable contract is [openapi.yaml](openapi.yaml) (OpenAPI 3.1), **generated from the Rust
types** — run `make openapi` to regenerate it (schemas come from the spec structs via
`schemars`, so they never drift). This page is the prose overview.

Base URL: `http://<server>` (default `http://127.0.0.1:7070`), or HTTPS when TLS is on.

## The object envelope

Every resource — built-in or custom — shares one JSON shape:

```json
{
  "apiVersion": "core/v1",
  "kind": "App",
  "metadata": {
    "name": "web",
    "namespace": "default",
    "labels": {},
    "resource_version": 42,
    "creation_timestamp": "1751587200"
  },
  "spec":   { "...": "desired state (user-owned)" },
  "status": { "...": "observed state (controller-owned)" }
}
```

Field names are **snake_case** — `resource_version`, `creation_timestamp` — with
`apiVersion` the one deliberate exception. `creation_timestamp` is **unix seconds as a
string**, not RFC 3339. Both are worth stating plainly because guessing camelCase here
is silent rather than loud: a client reads `undefined` and renders a blank column.
[openapi.yaml](openapi.yaml) is the authority, and it is generated from the Rust types.

On create, clients may omit `apiVersion`/`kind` (the URL's plural is authoritative) and
`resource_version` (0). `spec` is user-owned; `status` is written by controllers.

## Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/kinds` | List registered kinds (name, plural, namespaced) |
| `GET` | `/api/v1/version` | The control plane's version (authenticated — see Auth) |
| `POST` | `/api/v1/csr` | Sign a node's CSR into a 90-day identity (`{node, csr_pem, ticket}`). Open — see Auth. The CP assigns the CN from the authenticated identity — the CSR's own CN is ignored. A node holding a certificate may only renew itself (no `ticket` needed); a first-time joiner needs a valid, matching, one-time `ticket` (see `POST /api/v1/join-tickets`) — there is no other way in. |
| `POST` | `/api/v1/join-tickets` | Mint a one-time ticket authorizing one named node to obtain its own certificate (`{node, ttl_secs?}` → `{ticket, node, expires_at}`, shown once). **Admin only.** |
| `GET` | `/api/v1/summary` | Cluster rollup for a dashboard's landing page — see below. Refused to namespace-scoped tokens (it is cluster-wide data) |
| `GET` | `/api/v1/{plural}` | List objects of a kind (optionally `?namespace=`, `?limit=`/`?continue=`) |
| `GET` | `/api/v1/{plural}?watch=true` | Stream changes as Server-Sent Events |
| `GET` | `/api/v1/nodes?allocation=true` | Also report each Node's `status.allocated` (CPU/memory the scheduler has committed to it). Opt-in — it costs a walk of every App's placement map |
| `POST` | `/api/v1/{plural}` | Create an object |
| `GET` | `/api/v1/{plural}/{namespace}/{name}` | Get one object |
| `PUT` | `/api/v1/{plural}/{namespace}/{name}` | Replace an object |
| `DELETE` | `/api/v1/{plural}/{namespace}/{name}` | Delete an object |
| `GET` | `/api/v1/apps/{namespace}/{name}/logs` | Every replica's output (proxied to its node) |
| `POST` | `/api/v1/apps/{namespace}/{name}/exec` | Run `["cmd","arg"]` in a replica (**admin only**) |
| `GET` | `/healthz` | Liveness (`ok`) |
| `GET` | `/metrics` | Prometheus metrics (open, no auth) |
| `GET` | `/bootstrap` | This cluster's CA + advertised address (open — see Auth) |
| `POST` | `/heartbeat` | Node liveness (agents only; in-memory, off the store) |

`{plural}` is the kind's plural: `apps`, `services`, `ingresses`, `networkpolicies`,
`networks`, `nodes`, `events`, `namespaces`, `resourcedefinitions`, `jointickets`.

### List response

```json
{ "kind": "AppList", "apiVersion": "core/v1", "items": [ { /* object */ } ], "resource_version": 42 }
```

`resource_version` is the revision the snapshot was taken at — pass it to a `watch` to
receive every change after it (no gaps).

### Paging a list

`?limit=<n>` caps the number of items in the response. If it truncated, the response
carries a `continue` token; pass it back as `?continue=<token>` for the next page. The
last page has no token, so a client loop ends without an extra empty request.

```json
{ "kind": "NodeList", "apiVersion": "core/v1", "items": [ /* n items */ ],
  "resource_version": 42, "continue": "default/node-0199" }
```

Ordering is the store's — `(namespace, name)` — so paging is stable and gap-free within
a snapshot.

**This bounds the response, not the store scan.** The control plane still walks the kind
to build a page. What paging saves is serializing thousands of objects and shipping them,
which is the cost that actually makes a large list unusable in a browser. Don't build on
it expecting a cheap server-side read.

### Watch (SSE)

`GET /api/v1/apps?watch=true` returns `text/event-stream`; each event `data:` is a
changed object. Clients (CLI, agent) reconnect and resume. Reads are served from any
Raft replica.

### The cluster rollup (`/api/v1/summary`)

A dashboard's landing page wants a dozen numbers: how many nodes, how many ready, how
much of the cluster is committed, what's unhealthy. Answering that from the list
endpoints means downloading every Node and every App — tens of megabytes at 5000 nodes,
to render twenty numbers. So the control plane rolls it up:

```json
{
  "nodes":    { "total": 5000, "ready": 4998, "not_ready": 2, "unschedulable": 1 },
  "apps":     { "total": 120, "healthy": 118, "degraded": 2 },
  "replicas": { "desired": 5000, "scheduled": 4995, "ready": 4990, "pending": 5 },
  "sandboxes": 4990,
  "capacity":  { "cpu_cores": 40000.0, "memory_bytes": 10995116277760 },
  "allocated": { "cpu_cores": 12000.0, "memory_bytes": 3298534883328 },
  "used":      { "cpu_percent": 940000.0, "memory_bytes": 2199023255552,
                 "nodes_reporting": 4998 },
  "counts":    { "apps": 120, "nodes": 5000, "services": 40 },
  "degraded_apps": [ { "namespace": "default", "name": "api",
                       "desired": 4, "scheduled": 2, "ready": 1 } ],
  "warnings":  [ { "namespace": "default", "reason": "FailedSchedule",
                   "message": "no node fits", "involved_kind": "App",
                   "involved_name": "api", "timestamp": 1751587200 } ],
  "resource_version": 1234
}
```

**The response size does not grow with the cluster.** The counters are fixed, and
`degraded_apps` / `warnings` are top-N lists (20 each) — the counts above them stay
truthful totals. `resource_version` is the revision it was taken at, so a client can
open a watch from there.

`replicas.pending` — desired minus scheduled — is the "something is wrong" number:
replicas nothing fits, or nothing matched their selector. `replicas.ready` is separately
what the agents report actually running and passing health checks, so `scheduled` above
`ready` means placed-but-not-starting (bad image, crash loop).

Only ready nodes contribute to `capacity`: headroom on a node nothing can be scheduled
onto is not headroom.

`allocated` and `used` answer different questions and must not be conflated —
see [Measured utilization](#measured-utilization) below. `used` is **absent**, not zero,
when no node reported a measurement.

This does **not** replace `/metrics`, which is open, Prometheus-text, and
cluster-gauges-only. The rollup is authenticated, JSON, and carries the named detail a
human needs to act on.

### Measured utilization

Two different numbers, and every view that shows one has to say which it is:

- **Reserved** (`status.allocated` on a Node, an App's `spec.resources`) — what the
  scheduler has *committed*. An App with no `resources` block reserves nothing; a cluster
  where none of them declare any reserves nothing at all, however busy it is.
- **Measured** (`status.used` on a Node, `status.usage` on an App) — what the sandboxes
  are *actually consuming*, sampled by each node's agent.

The agent samples each sandbox's **process group** — a sandbox is a process tree, and
sampling only the leader reports a shell at 0% while its children saturate the machine —
using the same accounting `dsbx` enforces its CPU caps with, so the figure here and the
figure the runtime acts on cannot disagree. It rides the heartbeat:

```json
POST /heartbeat
{ "node": "node-a", "sandbox_count": 2, "ready": ["web-0"],
  "updated": ["web-0"], "stale": [],
  "usage": { "web-0": { "cpu_percent": 120.5, "memory_bytes": 314572800, "processes": 4 } } }
```

(`updated` / `stale` on the same beat are which replicas are running the current spec and
which an outdated one — the input to the rolling-update budget below. A replica in neither
is not running at all.)

and comes back **injected on read**, never stored:

```jsonc
// GET /api/v1/nodes/default/node-a
"status": { "used": { "cpu_percent": 120.5, "memory_bytes": 314572800, "sampled": 1 } }

// GET /api/v1/apps/default/web  — the same measurement, resolved per replica
"status": { "usage": { "web-0": { "cpu_percent": 120.5, "memory_bytes": 314572800,
                                  "processes": 4 } } }
```

Storing it is forbidden by the [scale model](design.md#scale-model-the-load-bearing-invariant):
it changes every few seconds for every sandbox in the cluster. It lives in the same
in-memory liveness as the heartbeat age, and a control-plane restart re-learns it within
one heartbeat interval.

`cpu_percent` is percent of **one** core, so `250.0` is two and a half cores busy. It is
**absent until the agent has two samples** of that sandbox — CPU time is cumulative, so a
rate needs an interval — which is why a Node's `sampled` count can be lower than its
sandbox count with nothing wrong. Throughout, **absent is not zero**: a missing
measurement means nothing measured it (an older agent, a runtime that cannot sample, a
sandbox that is not running), never that the workload is idle.

### Errors

Non-2xx responses carry `{ "error": "<message>" }`. Common codes: `404` (no such
object/kind), `409` (create conflict / version mismatch), `400` (bad body), `401`/`403`
(auth), `422` (validation).

### logs / exec are proxied

`logs` and `exec` are **subresources of the apiserver**, not node endpoints: the CP
authenticates the caller, resolves the App's placement, and forwards to the node itself.
Clients never contact a node directly — a node's port is reachable on the network and
`/exec` runs arbitrary commands in a sandbox, so only the control plane may call it. That
call is itself mTLS: the control plane presents its own certificate, and a node checks the
caller's identity is exactly the control plane's before serving anything but
`/healthz`+`/metrics` — a node's own certificate is CA-signed too, so without this check one
node could reach another's `/exec`. `exec` is admin-only for every role: the node role may
write App status but must never exec.

## Auth

- **Bearer token** — `Authorization: Bearer <token>`, shaped `flt_<role>_<ca-fp>_<secret>`.
  Roles: **admin** (mutate anything), **viewer** (GET only), and **namespace-scoped admin**
  (a tenant: full access within one namespace only). No tokens configured = open.
- **mTLS** — when the server runs with `--tls-client-ca`, a client may present a cert
  signed by that CA (optional but verified: a token-only client still works). This is how a
  **node** authenticates: a certificate whose CN is a valid node name *is* the node
  credential — the **node role** (reads state, writes its own Node/App status + Events,
  never deletes, never execs) with no token involved, scoped to acting as *that* node so it
  may write only its own Node object, not any node's. (The CN space reserves the control
  plane's own client identity, so the CP's certificate is never mistaken for a node.)
- **Join tickets** — a one-time, per-node credential (`POST /api/v1/join-tickets`, admin
  only) that authorizes obtaining a certificate for exactly the node it names. This is what
  a first-time joiner presents to `POST /api/v1/csr` in place of a bearer token or client
  cert — see that endpoint's row above.

`/healthz`, `/metrics`, and `/api/v1/csr` are always open to the bearer-token middleware —
`/api/v1/csr` does its own authorization inline (mTLS self-identity to renew, a join ticket
to join for the first time), because neither caller fits the bearer-token model everything
else uses.

`/raft/*` is not bearer-authenticated either, but when the control plane runs with mutual
TLS (a `--tls-client-ca` is configured) those endpoints require the caller's verified client
certificate to be the control plane's own identity (`fleet-client`) — a Raft peer presents
it, anything else (including a plain node certificate) is refused. `/raft/write` applies
arbitrary state and `/raft/join` admits a voter, so without this gate an unauthenticated
caller who could reach the port would control cluster state. Without mTLS there is no
verified identity to check, so `/raft/*` is open (the trusted-network / dev posture).

**`GET /bootstrap`** is also open, by design: it serves the cluster's CA certificate and
advertised address — public material the server already presents in every TLS handshake. A
joining node/client has no CA yet, so it cannot verify the server; it fetches the CA here
**sending no credentials**, checks it against the fingerprint embedded in its token, and
only then sends that token over verified TLS. An impostor can answer, but can't match the
pin, so the join aborts before any secret is exposed.

## Scheduling policy

Placement is decided **holistically by the control plane for the whole cluster** — it is
*not* a per-App field. Each replica is scored on several weighted dimensions and placed on
the best-fitting eligible node:

- **bin-pack** (best-fit) — consolidate work onto fewer nodes so whole nodes stay free for
  large / future workloads (this is what "maximize capacity" means: minimize stranded space);
- **balanced allocation** — keep each node's CPU and memory utilization even, so a node
  doesn't fill on one resource and strand the other;
- **app anti-affinity** — spread an App's own replicas across nodes for availability;
- **cross-App affinity** — honour what an App declared about *other* Apps (`spec.affinity`:
  `with` / `awayFrom`). A soft affinity outranks the three dimensions above combined, so it
  loses only when nothing satisfies it; `required: true` makes it a hard filter instead and
  leaves the replica pending. Names resolve in the App's **own namespace**.

The blend is **load-adaptive**: with spare capacity, availability (spread) is weighted up;
as the cluster fills, packing dominates so everything still fits. Out of the box this needs
no configuration. Operators can tune the weights **cluster-wide** on `fleet server` via the
environment (defaults in parentheses):

| Variable | Effect | Default |
|---|---|---|
| `FLEET_SCHED_PACK` | bin-pack / consolidation weight | `1.0` |
| `FLEET_SCHED_BALANCE` | CPU/memory balance weight | `0.5` |
| `FLEET_SCHED_SPREAD` | app anti-affinity (availability) weight | `1.0` |
| `FLEET_SCHED_AFFINITY` | cross-App affinity weight | `3.0` |

An App still controls *where it is eligible* (node-label `placement` selector, cross-App
`affinity`) and its scheduling `priority` (+ preemption) — but not the packing strategy.

## Rolling updates

Changing an App's spec rolls its replicas, and the **control plane decides which ones may
be recreated** — the budget is a property of the App across the whole cluster, not of any
one node. Two status fields carry it:

| Field | Meaning |
|---|---|
| `status.updatedReplicas` | Replicas the nodes report running the **current** spec |
| `status.rolling` | The replicas an agent is authorized to recreate right now |

Both are computed by the scheduler from what the agents report on their heartbeats (which
replicas are on the current spec, which are on an outdated one, which are ready) — tier-2
observed state, held in memory, never in Raft. The spec side is `max_unavailable`,
`max_surge` and `canary`; see [cli.md → Rolling updates](cli.md#rolling-updates).

## Extensibility

Register a new kind at runtime by POSTing a `ResourceDefinition`; it immediately becomes
routable at `/api/v1/{plural}` with the same verbs and watch — no server rebuild.
