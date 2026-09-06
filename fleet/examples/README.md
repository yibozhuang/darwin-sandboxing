<!-- SPDX-License-Identifier: MIT -->

# fleet examples

End-to-end, **runnable** examples. Each is its own folder with a real app (a `Dsbxfile`
that builds it), a manifest, a `run.sh` that does **build → push → deploy → verify**, and
a `README`. The registry itself runs *on fleet* (example 00), so the whole loop is
self-hosted — build an image, push it to the in-cluster registry, deploy, and the node
agent pulls it back.

## Quick start

```sh
make release            # build fleet + keg + dsbx (from the repo root)

cd fleet/examples
./up.sh                 # start a single-machine cluster + the in-cluster registry

cd 01-hello-app && ./run.sh     # build → push → deploy → logs
# … try any other example the same way …

cd .. && ./down.sh      # stop everything
```

`up.sh` runs `fleet server --agent` (control plane + node agent in one process) on the
default address, so the `fleet` CLI needs no `--server`. It's a **durable** control plane
(`--data-dir`) — kill it and restart and your Apps come back, with the sandboxes still
running (they're detached). No sudo required.

## The examples

| # | Folder | Shows |
|---|---|---|
| 00 | [00-registry](00-registry) | An OCI registry running **as a fleet App** (bootstraps the whole loop) |
| 01 | [01-hello-app](01-hello-app) | The minimal build→push→deploy→logs loop |
| 02 | [02-web-service-and-ingress](02-web-service-and-ingress) | `ports` → a Service; an Ingress gateway |
| 03 | [03-health-and-rollout](03-health-and-rollout) | Health probes, self-heal, rolling update `v1→v2` |
| 04 | [04-stateful-database](04-stateful-database) | Persistent volume (survives restart) |
| 05 | [05-scheduling](05-scheduling) | Priority + node-label placement (selector keeps an App pending) |
| 06 | [06-networkpolicy](06-networkpolicy) | Default-deny + allow-list between apps |
| 07 | [07-stateful-cluster](07-stateful-cluster) | Peer-to-peer cluster on per-replica IPs |
| 08 | [08-namespaces](08-namespaces) | Namespaces for grouping per team/env |
| 09 | [09-custom-resource](09-custom-resource) | Define a kind (CRD) **and consume it** from a client |
| 10 | [10-rbac](10-rbac) | Admin vs viewer tokens (read-only, 403 on write) |

## Single machine, no sudo — and where sudo unlocks more

Without root there's no per-sandbox overlay networking, so an App binds the **shared host
loopback** and is reachable at `127.0.0.1` — enough to run and verify every example. The
per-sandbox-IP layer (many replicas each on their own IP, Service/Ingress load-balancing,
`NetworkPolicy` enforcement, the cross-node overlay) needs `sudo fleet server --agent …`;
examples 02, 06, 07 note exactly what that adds. The model is in
[../docs/networking.md](../docs/networking.md).

## The `App` spec (quick reference)

```yaml
kind: App
metadata: { name: myapp, namespace: default, labels: { team: x } }
spec:
  image: 127.0.0.1:5001/myapp:1   # a keg image ref; the agent pulls it
  replicas: 3
  ports: [8080]                   # exposes a Service of the same name
  env: ["KEY=VALUE"]              # FLEET_REPLICA / FLEET_APP are injected too
  resources: { cpu: 1.0, memory: 536870912, gpu: false }
  priority: 0                     # higher = scheduled first / can preempt
  placement: { gpu: "true" }      # node-label selector (where it's eligible)
  affinity: { with: [cache], awayFrom: [batch], required: false }   # vs OTHER Apps
  max_unavailable: 1              # replicas that may be down at once during a roll
  max_surge: 0                    # extra replicas to run during a roll (0 = none)
  canary: 100                     # % of replicas a roll advances to before it holds
  health: { port: 8080, path: /healthz, failure_threshold: 3 }
  volumes: [{ name: data, env: DATA_DIR }]
```

Placement *strategy* is a cluster-wide scheduler setting, not a per-App field — see
[../docs/api.md](../docs/api.md). The full generated schema is in
[../docs/openapi.yaml](../docs/openapi.yaml).

## Useful commands

```sh
fleet get apps|services|ingresses|networkpolicies|nodes|events|cronjobs
fleet describe app web
fleet logs web              # logs from every replica
fleet scale web 5
fleet rollout status web / fleet rollout promote web / fleet rollout pause web
fleet cordon <node> / fleet drain <node> / fleet uncordon <node>
```

See [../docs/cli.md](../docs/cli.md) for the full CLI reference.
