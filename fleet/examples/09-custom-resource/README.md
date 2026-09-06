<!-- SPDX-License-Identifier: MIT -->

# 09 · Custom resources — define, consume, and write a controller

Extend the API with your own kind (**no server rebuild**), use it like a built-in, and
run an **operator** for it — a controller that watches the custom resource and acts on it,
itself deployed on the fleet cluster.

```sh
cd 09-custom-resource && ./run.sh
```

## 1. Define it

```yaml
kind: ResourceDefinition
metadata: { name: cronjobs }
spec: { kind: CronJob, plural: cronjobs, namespaced: true }
```

`CronJob` objects now work exactly like a built-in: `fleet apply`, `fleet get cronjobs`,
`fleet describe cronjob <name>`, watch, etc. Spec/status are free-form JSON.

## 2. Consume it (from a client)

There's no per-kind SDK — a client uses the same generic REST surface as for built-ins.
[`consume.sh`](consume.sh) shows it with plain `curl`:

| Op | Request |
|---|---|
| list | `GET  /api/v1/cronjobs` |
| get | `GET  /api/v1/cronjobs/<ns>/<name>` |
| create | `POST /api/v1/cronjobs` |
| update | `PUT  /api/v1/cronjobs/<ns>/<name>` |
| watch | `GET  /api/v1/cronjobs?watch=1` (SSE) |

## 3. Control it — an operator on fleet

[`controller/`](controller) is a small **Rust** operator (reuses fleet's own API client,
`fleet_api::client`). It runs as a fleet App and reconciles each `CronJob` into a managed
`App`:

```
CronJob nightly-report  ──►  App nightly-report-run   (runs the job image)
                        ──►  writes status back: { phase: Active, app, schedule }
CronJob deleted         ──►  its managed App is garbage-collected
```

`run.sh` builds it (`cargo build -p cronjob-controller`), packages it as an image, and
deploys it — then you can watch it work:

```sh
fleet get cronjobs                 # nightly-report (status written by the controller)
fleet get apps                     # cronjob-controller + nightly-report-run
fleet logs cronjob-controller      # "CronJob default/nightly-report -> manages App ..."
fleet delete cronjob nightly-report  # controller GCs nightly-report-run
```

**The pattern in ~90 lines:** read desired custom objects → create/update lower-level
resources to match → write status back → GC what's no longer wanted. Writes are
**idempotent** (only PUT on a real change) so the loop never reacts to its own writes, and
managed Apps carry a `managedBy` label so GC only ever touches what the controller owns
(never itself). This is exactly how fleet's own built-in controllers work — yours just
runs as an App.
