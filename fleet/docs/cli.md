# fleet CLI reference

One binary (`fleet`) is the control plane, the node agent, and the client.

## Global flags (client commands)

| Flag | Env | Default | Meaning |
|---|---|---|---|
| `--server <url>` | `FLEET_SERVER` | `http://127.0.0.1:7070` | Control-plane API address |
| `-n, --namespace <ns>` | | `default` | Namespace for the command |

Client auth (when the server has tokens): set `FLEET_TOKEN`. For mTLS, set `FLEET_CA`,
`FLEET_CLIENT_CERT`, `FLEET_CLIENT_KEY`.

## Running the cluster

### `fleet server` — control plane (apiserver)

```sh
fleet server [--listen 127.0.0.1:7070] [--agent]
             [--data-dir DIR] [--raft --raft-id N --raft-addr ADDR --join URL]
             [--token TOK | --token-file F] [--viewer-token TOK ...]
             [--tls-cert PEM --tls-key PEM [--tls-client-ca PEM]]
             [--dns 127.0.0.1:15353]
```

| Flag | Meaning |
|---|---|
| `--listen` | Address to serve the REST API on |
| `--agent` | Also run a node agent in-process (single-machine dev) |
| `--data-dir` | Persist state to disk (durable across restarts); omit for in-memory |
| `--raft` / `--raft-id` / `--raft-addr` / `--join` | Run as a Raft consensus group (HA); `--join URL` joins an existing cluster |
| `--token` / `--token-file` | Admin bearer token (full access) |
| `--viewer-token` | Read-only bearer token (GET only); repeatable |
| `--tls-cert` / `--tls-key` / `--tls-client-ca` | Serve HTTPS; `--tls-client-ca` requires mutual TLS |
| `--dns` | Serve cluster DNS (`*.fleet`) on a UDP address |

### `fleet agent` — node

```sh
fleet agent --server http://CP:7070 [--node NAME] [--advertise IP]
            [--dns IP:PORT] [--overlay] [--resync 2] [--mock-runtime]
```

| Flag | Meaning |
|---|---|
| `--server` | Control-plane API address to join |
| `--node` | This node's name (default: hostname) |
| `--advertise` | IP peers/log-fetches use to reach this node (default `127.0.0.1`) |
| `--dns` | Install `/etc/resolver/fleet` pointing at cluster DNS (root) |
| `--overlay` | Join the cross-node UDP overlay (utun; needs root) |
| `--resync` | Reconcile/poll interval in seconds |
| `--mock-runtime` | In-memory runtime (no dsbx) — for testing |

## Working with resources

| Command | Description |
|---|---|
| `fleet apply -f <file\|->` | Create/update resources from a YAML/JSON manifest (`-` = stdin) |
| `fleet get <kind> [name]` | List resources of a kind, or show one |
| `fleet describe <kind> <name>` | Full detail of one resource + its related events |
| `fleet delete <kind> <name>` | Delete a resource |
| `fleet logs <app>` | Logs from every replica of an App (fetched from the node running it) |
| `fleet exec <app> -- <cmd...>` | Run a command inside one of an App's replicas |

`<kind>` accepts singular, plural, or lowercase (`app`, `apps`, `App`). Kinds:
`apps`, `services`, `ingresses`, `networkpolicies`, `networks`, `nodes`, `events`,
`namespaces`, `resourcedefinitions`.

## App lifecycle

| Command | Description |
|---|---|
| `fleet scale <app> <replicas>` | Set an App's replica count |
| `fleet cordon <node>` | Mark a node unschedulable (keeps existing replicas) |
| `fleet uncordon <node>` | Make a cordoned/draining node schedulable again |
| `fleet drain <node>` | Cordon + evict a node's replicas (reschedule elsewhere) |

## Cluster operations

| Command | Description |
|---|---|
| `fleet gen-certs [--dir certs] [--san ...]` | Generate a TLS PKI (CA + server + client certs) |
| `fleet raft` | Show Raft cluster status |
| `fleet raft remove <id>` | Remove a node from the Raft cluster |

## Example: a full App manifest

```yaml
kind: App
metadata:
  name: api
  labels: { team: payments }
spec:
  image: api:2
  replicas: 4
  ports: [8080]
  resources: { cpu: 1.0, memory: 536870912 }   # 1 core, 512 MiB
  env: ["LOG=info"]
  strategy: spread            # or "binpack"
  priority: 100               # higher = placed first under contention
  placement: { gpu: "true" }  # node-label selector
  max_unavailable: 1          # rolling-update budget
  health: { port: 8080, path: /healthz, failure_threshold: 3 }
  volumes: [{ name: data, env: DATA_DIR }]      # persistent per-replica dir
```

Then, to expose it and lock it down:

```yaml
kind: Ingress
metadata: { name: api-in }
spec: { port: 9090, service: api }
---
kind: NetworkPolicy
metadata: { name: api-lock }
spec: { target: api, allow_from: [web] }        # only 'web' may reach 'api'
```
