---
name: fleet-extend
description: Extend fleet with a new resource kind or a controller. Use when adding a built-in kind, defining a custom resource (ResourceDefinition / CRD), or writing a controller/operator that watches a resource and reconciles it into other resources. Covers the reconcile loop pattern (idempotent writes, owner-label GC, leader-gating) and the RemoteStore/API client.
---

<!-- SPDX-License-Identifier: MIT -->

# Extend fleet: kinds & controllers

## The object model

Every kind — built-in or custom — is one generic `fleet_api::Object` envelope
(`apiVersion`, `kind`, `metadata`, `spec`, `status`) with the same REST + watch surface:

```
GET/POST /api/v1/<plural>            GET /api/v1/<plural>/<ns>        (list-all / namespaced list + create)
GET/PUT/DELETE /api/v1/<plural>/<ns>/<name>          GET /api/v1/<plural>?watch=1   (SSE)
```

## Add a built-in kind

1. Define the spec type in `fleet-api/src/kinds.rs` (derive `Serialize, Deserialize, JsonSchema, …`).
2. Register it (name/plural/namespaced) so the router + `fleet get` pick it up.
3. `make openapi` (the schema is generated from these types; a test enforces it).
4. If it needs reconciliation, add a controller loop in `fleet-server` and spawn it from the
   **leader-gated supervisor** in `fleet/crates/fleet/src/main.rs` (built-in controllers run
   only on the Raft leader). Keep writes off the hot path — see the scale model in `docs/design.md`.

## Add a custom resource (no rebuild)

Apply a `ResourceDefinition` (`spec: {kind, plural, namespaced}`) and the kind is immediately
routable + `fleet get`-able. Spec/status are free-form JSON. See `fleet/examples/09-custom-resource`.

## Write a controller / operator

Template: `fleet/examples/09-custom-resource/controller/` — a ~90-line Rust binary that runs
**as a fleet App** and reconciles `CronJob` objects into managed `App`s. It uses fleet's own
client (`fleet_api::client::build_agent`, a ureq agent); an in-cluster controller reaches the
API over the host loopback. In-tree controllers can use `fleet_agent::RemoteStore` (implements
the `Store` trait: list/get/create/update/delete/watch).

Follow these rules (they are the difference between a working operator and a broken one):

- **Reconcile is level-based:** each pass reads desired objects and makes the world match. A
  `watch` triggers it; a periodic tick is the backstop.
- **Idempotent writes:** only `PUT`/update when something actually changed. Writing status on
  every pass, when you also watch that kind, creates a feedback loop (your write wakes you).
- **Own by label, GC by label:** tag resources you manage with a `managedBy: <controller>`
  label and GC by that label — **never by name prefix** (a prefix like `site-` will match the
  controller's own App and it will delete itself).
- **Isolate + parallelize starts;** one failing create must not abort the pass.
