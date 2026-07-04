# fleet examples

Ready-to-apply manifests covering the fleet resource model, from a one-liner to a
stateful cluster. Each file is commented; apply any of them with:

```sh
fleet apply -f fleet/examples/02-web-service-and-ingress.yaml
```

A file may contain several resources separated by `---`. Get a single-machine cluster
first with `fleet server --agent` (see [../README.md](../README.md)).

| File | Covers |
|---|---|
| [01-hello-app.yaml](01-hello-app.yaml) | The minimal App (image + replicas) |
| [02-web-service-and-ingress.yaml](02-web-service-and-ingress.yaml) | Ports → Service (+ DNS), and Ingress for external access |
| [03-health-and-rollout.yaml](03-health-and-rollout.yaml) | Readiness/liveness probes, self-heal, `max_unavailable` rollout |
| [04-stateful-database.yaml](04-stateful-database.yaml) | Persistent volume + resource requests (a database) |
| [05-scheduling.yaml](05-scheduling.yaml) | `strategy` (spread/binpack), `priority`, node-label `placement` |
| [06-networkpolicy.yaml](06-networkpolicy.yaml) | Default-deny + allow-list between apps |
| [07-stateful-cluster.yaml](07-stateful-cluster.yaml) | Peer-to-peer cluster (Redis/Cassandra) on per-replica IPs |
| [08-namespaces.yaml](08-namespaces.yaml) | Namespaces + labels for grouping |
| [09-custom-resource.yaml](09-custom-resource.yaml) | Extending the API with a `ResourceDefinition` |

## The `App` spec (quick reference)

```yaml
kind: App
metadata: { name: myapp, namespace: default, labels: { team: x } }
spec:
  image: myapp:1            # required — a keg image tag on the nodes
  replicas: 3
  ports: [8080]             # exposes a Service of the same name
  env: ["KEY=VALUE"]
  resources: { cpu: 1.0, memory: 536870912, gpu: false }
  strategy: spread          # or binpack
  priority: 0               # higher = scheduled first / can preempt
  placement: { gpu: "true" }# node-label selector
  max_unavailable: 1        # rolling-update budget
  health: { port: 8080, path: /healthz, failure_threshold: 3 }
  volumes: [{ name: data, env: DATA_DIR }]
```

The full machine-readable schema for every kind is in
[../docs/openapi.yaml](../docs/openapi.yaml) (generated from the code).

## Useful commands

```sh
fleet get apps|services|ingresses|networkpolicies|nodes|events
fleet describe app web
fleet logs web              # logs from every replica
fleet scale web 5
fleet cordon <node> / fleet drain <node> / fleet uncordon <node>
```

See [../docs/cli.md](../docs/cli.md) for the full CLI reference.
