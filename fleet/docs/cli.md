# fleet CLI reference

One binary (`fleet`) is the control plane, the node agent, and the client.

## Global flags (client commands)

| Flag | Env | Default | Meaning |
|---|---|---|---|
| `--server <url>` | `FLEET_SERVER` | `http://127.0.0.1:7070` | Control-plane API address |
| `-n, --namespace <ns>` | | `default` | Namespace for the command |

Client auth comes from **`~/.fleet/config.toml`** (written by `fleet config fetch`), so
normally you set nothing. Environment variables override the file for one-offs:
`FLEET_SERVER`, `FLEET_TOKEN`, `FLEET_CA`, and `FLEET_CLIENT_CERT`/`FLEET_CLIENT_KEY` for
mTLS. `FLEET_HOME` relocates `~/.fleet` (handy for several clusters).

## Installing a cluster (`fleet bootstrap`)

`fleet bootstrap` installs fleet as a **launchd service** (starts at boot, restarts on
crash, logs to `/var/log/dev.dsbx.fleet-*.log`). It needs root, which fleet wants anyway
for per-sandbox IPs, pf, and the overlay.

A **control plane is a control plane and a node is a node** — separate processes, even on
the same machine. A machine that does both just runs both services, and its agent joins
over the network exactly like every other node: same token, same code path, no special
case.

```sh
# 1. On the control-plane machine — mints a PKI + tokens, starts the CP, prints both tokens.
sudo fleet bootstrap server --advertise alpha.local

# 2. Mint each node a one-time join ticket (run anywhere authenticated as admin):
fleet --server https://alpha.local:7070 --token flt_admin_<…> join-ticket --node bravo.local

# 3. On that node, join with the node token (pins the cluster CA) and its own ticket:
sudo fleet bootstrap agent --server https://alpha.local:7070 --token flt_node_<…> \
     --node bravo.local --join-ticket fjt_<…>

# 4. On your laptop:
fleet config fetch --server https://alpha.local:7070 --token flt_admin_<…>
fleet get nodes
```

| Command | What it does |
|---|---|
| `fleet bootstrap server --advertise <host> [--listen 0.0.0.0:7070]` | Mint `/var/lib/fleet/pki` + `/var/lib/fleet/tokens.toml`, run the CP under launchd. Idempotent — re-running reuses the PKI/tokens, so it won't invalidate nodes. |
| `fleet join-ticket --node <name> [--ttl-secs 3600]` | Mint the one-time ticket that node needs to obtain its own certificate. Admin only; print it once and hand it to that node. |
| `fleet bootstrap agent --server <url> --token <flt_node_…> --join-ticket <fjt_…> [--node <name>]` | Pin the cluster CA, obtain this node's certificate (consuming the ticket), run a node agent under launchd. |
| `fleet config fetch --server <url> --token <flt_admin_…>` | Verify + save this cluster's config to `~/.fleet/config.toml`. |
| `fleet config show` | Show the saved config (token redacted). |

### Tokens, and why they carry a fingerprint

`fleet bootstrap server` mints two tokens, shaped `flt_<role>_<ca-fingerprint>_<secret>`:

- **`flt_admin_…`** — cluster admin, for you and your CLI. Never give it to a node.
- **`flt_node_…`** — **not an API credential**. A node authenticates by its own
  certificate (below), not a token. This token survives only as the artifact
  `fleet bootstrap agent` uses to **pin the cluster CA** on first contact: its embedded
  fingerprint (see below) is checked against the CA the new machine fetches, so an impostor
  control plane is refused before any join proceeds.

The embedded CA fingerprint solves the bootstrap chicken-and-egg. A new machine has no CA,
so it can't verify the control plane's certificate. It fetches the CA from the open
`GET /bootstrap` endpoint (a CA is public — the server already presents it in every TLS
handshake) **sending no credentials**, then checks that CA against the fingerprint in its
token. Only if they match does it store the config and send the token, over fully verified
TLS. An impostor can serve its own CA, but can't match the pin — the join aborts before any
secret is exposed. No trust-on-first-use, no copying certs around by hand.

### Per-node identity

Each node is issued its own **certificate** at join, naming it, signed by the cluster CA —
required, not optional: a node can't run without one.

```
fleet join-ticket --node bravo.local
  -> a one-time ticket naming exactly this node, admin-only, shown once

sudo fleet bootstrap agent --server https://alpha.local:7070 --token flt_node_<…> \
     --node bravo.local --join-ticket fjt_<…>
  -> generates a keypair on the node (the private key never leaves it)
  -> sends a CSR + the ticket; the control plane checks the ticket, signs the CSR as
     CN=<this node>, and consumes the ticket (it cannot be redeemed again)
  -> /var/lib/fleet/node.crt + node.key (0600); the agent presents them on every call, and its
     own /logs+/exec endpoint (which the control plane calls to serve `fleet logs`/`fleet
     exec`) is mTLS, open only to the control plane's own identity
```

Why it matters: with only a shared secret, every agent — and every *caller* of that secret
— is indistinguishable, so any node could overwrite any other node's status, and any
holder of the join token could mint a certificate for any name. With a certificate the
control plane knows *which* node is calling and holds it to acting as itself — `bravo`
reporting `charlie`'s status gets a **403**. Reads stay cluster-wide (an agent needs the
whole picture).

- **The control plane never trusts the CSR's Common Name.** It assigns the name from the
  identity it authenticated; a CSR is attacker-controlled input.
- **A join ticket is single-node, single-use, and time-limited.** It names exactly one
  node and is consumed the instant it's redeemed — a second attempt with the same ticket,
  or a ticket minted for a different name, is refused. This is what stops the shared node
  token from being enough, by itself, to obtain any node's certificate.
- **Certificates last 90 days and the agent renews them automatically** — it checks every
  6h and renews once past half-life (45d), so a stolen credential expires; that's the point
  of certificates over a token. Renewal authenticates with the certificate the node already
  holds (no ticket needed — it's proving it's already this node, not joining fresh). The
  45-day slack means a control plane that's down (or an operator on holiday) doesn't lock
  nodes out: a failed attempt is logged with the time remaining, retried on the next check,
  and never discards the working certificate.
- **After renewing, the agent exits and launchd restarts it** (`KeepAlive`) — a sub-second
  gap roughly every 45 days. Its HTTPS client reads the certificate at startup and can't
  swap it while running, so the alternative is presenting a certificate already replaced.
  Renewal runs only for the certificate the bootstrap installed at `/var/lib/fleet/node.crt`;
  an externally-managed one (a different `FLEET_CLIENT_CERT`) is left to its owner, and an
  agent run outside launchd has nothing to restart it. Watch it happen:
  `log show --predicate 'process == "fleet"' | grep renew`, or `/var/log/dev.dsbx.fleet-agent.log`.
- **A node holding a certificate may only renew *itself***, never request another name.
- A raw `fleet agent` (not `bootstrap agent`) needs `FLEET_CLIENT_CERT`/`FLEET_CLIENT_KEY`/
  `FLEET_CA` already pointing at a valid certificate — it refuses to start otherwise, rather
  than opening an unauthenticated port on the network. `fleet bootstrap agent` is what
  obtains one; there's no other supported way to run a real (networked) node.

The CA private key lives only on the control plane (`/var/lib/fleet/pki/ca-key.pem`, 0600).
Anyone holding it can mint any identity.

### If you lose `~/.fleet/config.toml`

Re-run the same fetch — it's the recovery path, not just the setup path:

```sh
fleet config fetch --server https://alpha.local:7070 --token flt_admin_<…>
```

Lost the token too? It's on the control plane, root-only:

```sh
ssh admin@alpha.local 'sudo cat /var/lib/fleet/tokens.toml'
```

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
| `--raft` | Run as a Raft consensus group (HA); single node until members are added |
| `--join <url>` | Add this node to an existing cluster (implies `--raft`) — the URL of any member |
| `--learner` | With `--join`: join as a non-voting **read replica** (scales reads without enlarging the write quorum) instead of a voter |
| `--raft-addr` | Address peers reach this node at (default `--listen`) |
| `--raft-id` | Node id — **auto-derived** from the address; you rarely set it |
| `--token` / `--token-file` | Admin bearer token (full access) |
| `--viewer-token` | Read-only bearer token (GET only); repeatable |
| `--tls-cert` / `--tls-key` / `--tls-client-ca` | Serve HTTPS; `--tls-client-ca` requires mutual TLS |
| `--dns` | Serve cluster DNS (`*.fleet`) on a UDP address |

### `fleet agent` — node

```sh
fleet agent --server https://CP:7070 [--node NAME] [--advertise IP]
            [--dns IP:PORT] [--overlay] [--resync 2] [--mock-runtime]
```

| Flag | Meaning |
|---|---|
| `--server` | Control-plane API address to join |
| `--node` | This node's name (default: hostname). The control plane reaches this node's `logs`/`exec` endpoint over mTLS **by this name** — it's the only host the node's certificate is valid for — so the name must resolve/route from the control plane. Name the node by an IP if its hostname doesn't. |
| `--advertise` | This node's reachable IP for the cross-node overlay (default `127.0.0.1`). Not used for the log endpoint — see `--node`. |
| `--dns` | Install `/etc/resolver/fleet` pointing at cluster DNS (root) |
| `--overlay` | Join the cross-node UDP overlay (utun; needs root) |
| `--resync` | Reconcile/poll interval in seconds |
| `--mock-runtime` | In-memory runtime (no dsbx) — for testing |

This is the bare command the launchd service (`fleet bootstrap agent`) actually runs; it
needs `FLEET_CLIENT_CERT`/`FLEET_CLIENT_KEY`/`FLEET_CA` already set, pointing at a valid
certificate (see [Per-node identity](#per-node-identity)) — it refuses to start otherwise.
Running it directly is only useful once you already hold a certificate; to join a node for
the first time, use `fleet bootstrap agent`, which obtains one.

## Bootstrapping a cluster

```sh
# Single-machine dev: everything in one process, no certificates involved.
fleet server --agent                           # in-memory
fleet server --agent --raft --data-dir /var/fleet   # HA-capable + durable

# A real (multi-machine) cluster: see "Installing a cluster" above for the full,
# certificate-issuing join flow (fleet bootstrap server / join-ticket / bootstrap agent).

# Add control-plane replicas for HA — run on each extra CP machine
fleet server --join https://<cp-host>:7070 --raft-addr <this-host>:7070 --data-dir /var/fleet
```

`fleet server` prints join commands (with your address filled in) on startup.
Node ids are derived automatically, so `--join` is the only flag you need to grow the
control plane.

**Voters vs learners.** Keep the voter count small (3 or 5) — every voter enlarges the
write quorum, so more voters mean slower writes but more fault tolerance. To scale
*reads* past that, add **learners** (`--join <url> --learner`): non-voting replicas that
receive the data and serve reads without joining the quorum. Point read-heavy clients at
learners, and writes/heartbeats at a voter.

## Working with resources

| Command | Description |
|---|---|
| `fleet apply -f <file\|->` | Create/update resources from a YAML/JSON manifest (`-` = stdin) |
| `fleet get <kind> [name]` | List resources of a kind, or show one |
| `fleet describe <kind> <name>` | Full detail of one resource + its related events |
| `fleet delete <kind> <name>` | Delete a resource |
| `fleet logs <app>` | Logs from every replica of an App (fetched from the node running it) |
| `fleet exec <app> -- <cmd...>` | Run a command inside one of an App's replicas |
| `fleet version` | Versions of the client, the local `dsbx` runtime, and the control plane it points at (warns on skew) |

`<kind>` accepts singular, plural, or lowercase (`app`, `apps`, `App`). Kinds:
`apps`, `services`, `ingresses`, `networkpolicies`, `networks`, `nodes`, `events`,
`namespaces`, `resourcedefinitions`, `jointickets`.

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
| `fleet join-ticket --node <name> [--ttl-secs 3600]` | Mint the one-time ticket a node needs to obtain its own certificate (admin only) |
| `fleet raft` | Show Raft cluster status |
| `fleet raft remove <id>` | Remove a node from the Raft cluster |

## Backup, restore, migrate

| Command | Description |
|---|---|
| `fleet snapshot [-o FILE]` | Write every cluster resource to a file, 0600 (cluster-admin only) |
| `fleet restore -f FILE [--dry-run]` | Replay a snapshot into a cluster. Re-runnable: objects already present are skipped |
| `fleet restore -f FILE --with-trustees` | Also restore Trustees — see the warning below |
| `fleet restore -f FILE --migrate` | Restore into a cluster that has its **own** nodes: skip the snapshot's `Node` objects |
| `fleet trustee reseed <name> [--holders 5]` | Re-wrap every Secret this device can open for the new cluster's nodes |

A snapshot is **cluster resources only**. It does *not* contain node-local volume data, nor
the control plane's `/var/lib/fleet` (the CA, its key, the minted tokens) — back that up
separately, or restored node certificates won't validate and nothing can join. `Event` and
`JoinTicket` are excluded by design: the first is audit churn, and restoring the second would
resurrect a single-use credential that had already been redeemed.

Use `--migrate` when the destination is a *different* cluster that is already running rather
than a rebuild of the one the snapshot came from. Without it you get a `Node` object per
machine in the old cluster, none of which will ever heartbeat.

Migrating onto **new hardware** leaves Secrets sealed to Enclave keys that no longer exist —
the objects arrive intact and unopenable. Run `fleet trustee reseed <name>` afterwards, on a
device enrolled as a trustee *before* the migration, to re-wrap them for the new nodes. See
[secrets.md](secrets.md).

**`--with-trustees` is off by default and that matters.** Restore is additive, so replaying a
snapshot into a live cluster would add its trustees to yours — and every Secret created
afterwards is wrapped for every trustee, so a snapshot you did not produce would hand its
author access to your future secrets. Pass it only for your own snapshot. Treat the file
itself as sensitive: it is inert without a node or trustee key, but it is every namespace's
objects, Secrets included in sealed form. See [secrets.md](secrets.md).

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
  priority: 100               # higher = placed first under contention
  placement: { gpu: "true" }  # node-label selector
  max_unavailable: 1          # rolling-update budget
  health: { port: 8080, path: /healthz, failure_threshold: 3 }
  volumes:                                      # what backs a volume is `source`;
    - { name: data, env: DATA_DIR }             # omitted = fleet-managed per-replica dir
    - { name: keep, source: { managed: { reclaim: retain } } }   # keep data on App delete
    - { name: sock, source: { hostPath: { path: /var/run/x.sock, readOnly: true } } }
    - { name: settings, source: { config: { name: web-settings } } }   # files from a Config
  # A hostPath shares an existing node path: cluster-admin only, and each agent must
  # permit it (`--host-path-allow`, empty by default). `fleet get volumes` lists the
  # managed volumes + their phase; host paths and Config projections have no lifecycle
  # record — neither holds data fleet owns.
```

### Config

Named data a workload reads as **files**, so settings aren't baked into an image. Each key
becomes a file; the value is its contents.

```yaml
kind: Config
metadata: { name: web-settings }
spec:
  data:
    greeting: "hello"
    app.conf: |
      mode = production
```

Mount it with `source: { config: { name: … } }`. The directory is shared **read-only**, its
path is exposed as `$FLEET_VOLUME_<NAME>` (plus `env:` if set), and the reference resolves
in the **App's own namespace** — there is no field for another one, so a Config never
crosses a namespace boundary.

**Updating a Config does not restart the workload.** The agent rewrites the files in place,
removing files whose key is gone; a workload that needs live reload watches its own file.
Keys are validated as file names, and a Config is capped at 256 KiB because it lives in the
Raft log and every snapshot.

Config is **plain text**, readable back through the API, and replicated to every control
plane. Anything that must not be readable belongs in a `Secret` — see
[secrets.md](secrets.md).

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
