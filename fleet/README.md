<!-- SPDX-License-Identifier: MIT -->

# fleet

An orchestrator for **macOS sandbox fleets** — deploy and run any app across many Macs
Workloads run as [dsbx](../dsbx) sandboxes, packaged using [keg](../keg) as OCI images.

```
┌── fleet server ─────────────┐        ┌── fleet agent (node) ──┐
│  apiserver (REST) + Raft    │◀──────▶│  reconcile loop         │
│  scheduler · controllers    │  HTTP  │  runs dsbx sandboxes     │
│  DNS · services · metrics   │  +mTLS │  overlay · health · pf   │
└─────────────────────────────┘        └──────────────────────────┘
        ▲  fleet (CLI)  ▲                many agents, one server
```

One binary, three roles: `fleet server` (control plane), `fleet agent` (node), and
`fleet <verb>` (CLI client).

## Quickstart (single machine)

```sh
# Install the published binaries (see the repo root README) so `fleet` is on your PATH,
# or build from source:  make release && alias fleet=./target/release/fleet

# 1. Control plane + an in-process agent (dev mode), in one terminal:
fleet server --agent

# 2. Deploy an app (in another terminal):
cat <<'EOF' | fleet apply -f -
kind: App
metadata: { name: web }
spec:
  image: web:1          # a keg image on this machine
  replicas: 3
  ports: [8080]
EOF

fleet get apps          # NAME  READY  ...
fleet get services      # endpoints (per-replica overlay IPs)
fleet logs web          # logs from every replica
fleet describe app web  # detail + recent events
fleet scale web 5
```

A real cluster is one `fleet server` and many `fleet agent --server <addr>` (see
[docs/cli.md](docs/cli.md)).

## Core concepts

| Kind | What it is |
|---|---|
| **App** | A workload: an image + replica count + resources/ports/volumes/health/policy. The unit you deploy. |
| **Service** | A stable name for an App's replicas; endpoints track ready replicas. `<name>.fleet` resolves via cluster DNS. |
| **Ingress** | Exposes a Service on a node port (north-south TCP gateway). |
| **NetworkPolicy** | Which Apps may reach a target App (pf rules between sandbox IPs). |
| **Node** | A machine running an agent. `fleet cordon/drain` control scheduling. |

Everything is an object with the same envelope (`apiVersion`/`kind`/`metadata`/`spec`/
`status`) and the same REST verbs — extensible via `ResourceDefinition`.

## What it does

- **Scheduling** — one holistic, cluster-wide placement policy (no per-App strategy):
  best-fit bin-pack + resource-balance + app-anti-affinity, weighted for current cluster
  load to maximize usable capacity while keeping Apps available. Plus node-label
  selectors, cross-App affinity/anti-affinity (`with` / `awayFrom`, soft or required),
  priority + preemption, and cordon/drain. Tune the weights cluster-wide with
  `FLEET_SCHED_PACK` / `_BALANCE` / `_SPREAD` / `_AFFINITY` (sensible defaults out of the
  box).
- **Networking** — per-sandbox IPs (co-locate fixed-port replicas), a plain-UDP overlay
  for cross-node reach, cluster DNS, `NetworkPolicy`, `Ingress`.
- **Stateful** — node-local persistent volumes that survive restart/reschedule.
- **Health & rollout** — TCP/HTTP probes, readiness-gated endpoints, self-heal, and
  health-gated rolling updates decided cluster-wide, not per node: `max_unavailable`,
  `max_surge` (roll with no dip in capacity) and `canary` + `fleet rollout promote`.
- **Operations** — Raft HA + disk persistence, mTLS on every hop, RBAC, cluster DNS,
  Prometheus metrics, structured/JSON logs with request tracing.

## Docs

- [docs/design.md](docs/design.md) — architecture + the scale model (control plane, agent, how it reaches 5K nodes)
- [docs/cli.md](docs/cli.md) — CLI reference (every command + flags)
- [docs/api.md](docs/api.md) — REST API surface (resource model, verbs, watch)
- [docs/networking.md](docs/networking.md) — networking model (per-sandbox IPs, overlay, discovery, policy, ingress)
- [docs/secrets.md](docs/secrets.md) — Config & Secret: the envelope model, why the control plane can't read a secret, and what that does/doesn't protect
- [docs/roadmap.md](docs/roadmap.md) — open follow-ups + decided-against
- [docs/openapi.yaml](docs/openapi.yaml) — OpenAPI 3.1 spec for the REST API

## Layout

```
crates/
  fleet-api      resource envelope, kinds, store trait, client helpers
  fleet-server   apiserver, scheduler, controllers, Raft, DNS, metrics
  fleet-agent    node reconcile loop, dsbx runtime, overlay, health, pf
  fleet          the CLI + server/agent entrypoints
```
