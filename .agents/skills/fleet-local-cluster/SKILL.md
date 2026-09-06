---
name: fleet-local-cluster
description: Run and debug a fleet cluster locally — start a single-machine control plane + agent, deploy apps, read logs, and diagnose failures. Use when testing fleet changes, running fleet/examples, or investigating why an App won't schedule or run (image pulls, port conflicts, stale sandboxes, node NotReady, controller not reconciling).
compatibility: macOS. No sudo for basic runs; per-sandbox IP networking (Service/Ingress/NetworkPolicy/overlay) needs sudo.
---

<!-- SPDX-License-Identifier: MIT -->

# Run & debug a local fleet cluster

## Bring one up

```sh
cd fleet/examples && ./up.sh          # durable control plane + in-process agent (127.0.0.1:7070)
                                      # + the in-cluster registry (example 00) at 127.0.0.1:5001
(cd 01-hello-app && ./run.sh)         # build -> push -> deploy -> logs; any NN-*/run.sh works
./down.sh                             # stop the server AND the detached sandboxes
```

The CLI needs no `--server` (default `127.0.0.1:7070`). A bare node is just `fleet server --agent`.
The e2e loop is: `keg build` → `keg push 127.0.0.1:5001/<img>` → `fleet apply` (image = that ref) → the agent pulls + runs it via dsbx.

## Inspect

```sh
fleet get apps|services|nodes|events|cronjobs        # -n <ns> to scope
fleet describe app <name>       fleet logs <app>      fleet exec <app> -- <cmd>
fleet scale <app> N             fleet drain <node>    fleet get apps  # READY = replicas
fleet rollout status <app>      # replicas on the current spec + what holds the rest
fleet get volumes    # stateful data lifecycle: Bound / Released (retained) / Available
```

**Rolling updates are decided by the control plane, not the agents.** The scheduler
republishes `status.rolling` (the replicas an agent may recreate now) from what the nodes
report on their heartbeats — which replicas are on the current spec (`updated`), which on
an outdated one (`stale`), which are ready — so `max_unavailable` / `max_surge` / `canary`
hold *across* nodes. `status.updatedReplicas` is how far the roll has got.
`fleet rollout promote <app>` opens a canary gate (writes `canary: 100`), `pause` writes 0.

Volume data lives at `/var/db/fleet/volumes/<ns>~<app>-<replica>/<name>` for root, or
`~/.fleet/volumes/<ns>~<app>-<replica>/<name>` without root (`FLEET_VOLUME_ROOT` overrides it). Deleting an App
reclaims it (default); `source: { managed: { reclaim: retain } }` keeps it as a
`Released` Volume until `fleet delete volume <app>.<vol> -n <ns>`. `fleet get volumes`
shows NAME / NAMESPACE / PHASE / APP.

`source: { hostPath: { path: /private/var/run/x.sock, readOnly: true } }` shares an
existing node path instead (no Volume record, no reclaim — fleet doesn't own it). It
needs a cluster-admin token AND the agent started with `--host-path-allow <path>`
(empty by default); otherwise the replica refuses to start and the agent logs why.
See `docs/design.md` → "Volumes (stateful Apps)".

`source: { config: { name: web-settings } }` projects a `Config` as files (one per key),
read-only, resolved in the App's own namespace. Updating the Config rewrites the files in
place and does **not** restart the replica. `fleet get configs` lists them; the content is
plain text.

`source: { secret: { name: db-creds } }` is the same shape, encrypted: the control plane
cannot read it, and only a node running the replica is served the ciphertext.

```sh
fleet trustee enroll my-laptop     # once per operator device; do at least two
fleet secret create db-creds --from-file password=./pw   # sealed locally, never readable back
fleet snapshot -o cluster.json     # cluster-admin only; not volume DATA, not /etc/fleet
```

Needs `fleet-sekeyd` (Swift/CryptoKit, built by `make build`) on every node that holds
secrets — without it a node runs everything else but logs that it cannot hold or receive
them. See `docs/secrets.md`.

## No-sudo vs sudo

Without root there is **no per-sandbox overlay IP**, so an App binds the **shared host loopback** — reachable at `127.0.0.1:<port>` (one replica per port; co-located replicas on the same port collide). `sudo fleet server --agent …` gives each replica its own `100.64.x.y`, enabling many replicas, real Service endpoints, Ingress load-balancing, and `NetworkPolicy` enforcement.

## Debugging (drop below fleet to dsbx/keg)

```sh
dsbx list                         # sandboxes the agent created + status (running/exited)
dsbx state <replica> --json       # exit code, pid
cat ~/.dsbx/<replica>/stdout.log  ~/.dsbx/<replica>/stderr.log   # actual app output/crash
tail -f ~/.fleet/dev/server.log   # control-plane + agent logs
keg ps -a                         # keg container records
```

## Common failure modes

- **App stuck 0/N, no sandboxes:** the node is likely NotReady (heartbeat) or an image can't be pulled. Check `fleet get nodes` and the app's image ref resolves to the running registry (`curl 127.0.0.1:5001/v2/`).
- **`Address already in use` on a port:** something else holds it (port **5000 = macOS AirPlay**), or a leftover **detached** sandbox from a previous run — `./down.sh` (kills detached dsbx sandboxes), or `dsbx delete <id> --force`.
- **Rebuilt an image but the old code runs:** the agent **caches a pulled tag** and won't re-pull the same tag; clear it with `keg rmi 127.0.0.1:5001/<img>` (or use a new tag), then delete + re-apply the App to restart it.
- **A roll never starts / stalls:** the authorization comes from the control plane, so check `fleet get app <name> -o yaml` for `status.rolling` and `status.updatedReplicas`. Empty `rolling` with `updatedReplicas < replicas` is either the budget waiting on a replica to come back ready, or a `canary` holding on purpose (`fleet rollout status` says which).
- **Extra replicas appear during a roll:** that's `max_surge` — ordinary replicas at the indices past `replicas`, withdrawn when the roll finishes. `status.scheduledReplicas > spec.replicas` while it lasts.
- **Nothing places despite free capacity:** a `required` cross-App `affinity` is a hard filter like the node selector — `with: [x]` needs `x` already placed somewhere, `awayFrom: [y]` needs a node without `y`. Soft (the default) always places.
- **Self-heal is automatic:** the agent recreates a sandbox whose process died, starts replicas concurrently (one failing pull won't block others), and `prune`s records for deleted Apps. A stalled reconcile no longer starves heartbeats (heartbeat runs in its own task).

See `fleet/docs/design.md` (architecture) and `fleet/docs/networking.md` (the IP model).

## Networking and storage

- Each node has 253 sandbox addresses. Root launches require an allocated IP/UID, and
  retired replicas must be successfully removed before their IPs and UIDs are reassigned.
  Propagate removal failures; a failed or timed-out stop must keep the old reservation.
- Overlay test locks do not own routes. A test arms cleanup only after creating its overlay,
  and cleanup must match that interface; skipping on an existing route must leave it intact.
- Reverse translations retain TCP closing state across final ACKs. Completed connections
  must expire without exhausting the bounded table; a new SYN may reopen a reused tuple.
- Self-bind private ports are reachable only at their owner's IPv4 address, including for
  local callers; reject other local addresses and IPv6 before local pf passes create state.
  Reserve mappings across reconciles and recover them from runtime records after restart.
  Redirects must describe actual running listeners until the authorized rollout stops them.
- Uninjected cross-node traffic needs a UID/egress-checked gateway-source pass before the
  anti-spoof deny, plus reverse destination translation for replies. Root network tests must
  load `NetPolicy::apply`, not an isolated pass rule. Only exact socket tuples or pf states
  newer than the current ruleset can establish identity; a remembered port alone cannot.
- Root volumes use `/var/db/fleet/volumes`; unprivileged agents use `$HOME/.fleet/volumes`,
  with `FLEET_VOLUME_ROOT` as an override. Use only the current storage layout; do not add
  automatic migrations. Startup recursively chowns managed data without
  following symlinks; parent traversal must remain possible. Host paths are never chowned.
