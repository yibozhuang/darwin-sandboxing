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

## Extensibility

Register a new kind at runtime by POSTing a `ResourceDefinition`; it immediately becomes
routable at `/api/v1/{plural}` with the same verbs and watch — no server rebuild.
