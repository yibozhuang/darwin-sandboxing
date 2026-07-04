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
  "apiVersion": "v1",
  "kind": "App",
  "metadata": {
    "name": "web",
    "namespace": "default",
    "labels": {},
    "resourceVersion": 42,
    "creationTimestamp": "2026-07-04T00:00:00Z"
  },
  "spec":   { "...": "desired state (user-owned)" },
  "status": { "...": "observed state (controller-owned)" }
}
```

On create, clients may omit `apiVersion`/`kind` (the URL's plural is authoritative) and
`resourceVersion` (0). `spec` is user-owned; `status` is written by controllers.

## Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/kinds` | List registered kinds (name, plural, namespaced) |
| `GET` | `/api/v1/{plural}` | List objects of a kind (optionally `?namespace=`) |
| `GET` | `/api/v1/{plural}?watch=true` | Stream changes as Server-Sent Events |
| `POST` | `/api/v1/{plural}` | Create an object |
| `GET` | `/api/v1/{plural}/{namespace}/{name}` | Get one object |
| `PUT` | `/api/v1/{plural}/{namespace}/{name}` | Replace an object |
| `DELETE` | `/api/v1/{plural}/{namespace}/{name}` | Delete an object |
| `GET` | `/healthz` | Liveness (`ok`) |
| `GET` | `/metrics` | Prometheus metrics (open, no auth) |
| `POST` | `/heartbeat` | Node liveness (agents only; in-memory, off the store) |

`{plural}` is the kind's plural: `apps`, `services`, `ingresses`, `networkpolicies`,
`networks`, `nodes`, `events`, `namespaces`, `resourcedefinitions`.

### List response

```json
{ "kind": "AppList", "apiVersion": "v1", "items": [ { /* object */ } ], "resourceVersion": 42 }
```

`resourceVersion` is the revision the snapshot was taken at — pass it to a `watch` to
receive every change after it (no gaps).

### Watch (SSE)

`GET /api/v1/apps?watch=true` returns `text/event-stream`; each event `data:` is a
changed object. Clients (CLI, agent) reconnect and resume. Reads are served from any
Raft replica.

### Errors

Non-2xx responses carry `{ "error": "<message>" }`. Common codes: `404` (no such
object/kind), `409` (create conflict / version mismatch), `400` (bad body), `401`/`403`
(auth), `422` (validation).

## Auth

- **Bearer token** — `Authorization: Bearer <token>`. Admin tokens may mutate; viewer
  tokens are GET-only (else `403`). No tokens configured = open.
- **mTLS** — when the server runs with `--tls-client-ca`, clients must present a client
  cert signed by that CA.

`/healthz`, `/metrics`, and `/raft/*` are always open.

## Scheduling policy

Placement is decided **holistically by the control plane for the whole cluster** — it is
*not* a per-App field. Each replica is scored on several weighted dimensions and placed on
the best-fitting eligible node:

- **bin-pack** (best-fit) — consolidate work onto fewer nodes so whole nodes stay free for
  large / future workloads (this is what "maximize capacity" means: minimize stranded space);
- **balanced allocation** — keep each node's CPU and memory utilization even, so a node
  doesn't fill on one resource and strand the other;
- **app anti-affinity** — spread an App's own replicas across nodes for availability.

The blend is **load-adaptive**: with spare capacity, availability (spread) is weighted up;
as the cluster fills, packing dominates so everything still fits. Out of the box this needs
no configuration. Operators can tune the weights **cluster-wide** on `fleet server` via the
environment (defaults in parentheses):

| Variable | Effect | Default |
|---|---|---|
| `FLEET_SCHED_PACK` | bin-pack / consolidation weight | `1.0` |
| `FLEET_SCHED_BALANCE` | CPU/memory balance weight | `0.5` |
| `FLEET_SCHED_SPREAD` | app anti-affinity (availability) weight | `1.0` |

An App still controls *where it is eligible* (node-label `placement` selector) and its
scheduling `priority` (+ preemption) — but not the packing strategy.

## Extensibility

Register a new kind at runtime by POSTing a `ResourceDefinition`; it immediately becomes
routable at `/api/v1/{plural}` with the same verbs and watch — no server rebuild.
