---
name: fleet-local-cluster
description: Run and debug a fleet cluster locally — start a single-machine control plane + agent, deploy apps, read logs, and diagnose failures. Use when testing fleet changes, running fleet/examples, or investigating why an App won't schedule or run (image pulls, port conflicts, stale sandboxes, node NotReady, controller not reconciling).
compatibility: macOS. No sudo for basic runs; per-sandbox IP networking (Service/Ingress/NetworkPolicy/overlay) needs sudo.
---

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
fleet get volumes    # stateful data lifecycle: Bound / Released (retained) / Available
```

Volume data lives at `~/.fleet/volumes/<ns>~<app>-<replica>/<name>`. Deleting an App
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
- **Self-heal is automatic:** the agent recreates a sandbox whose process died, starts replicas concurrently (one failing pull won't block others), and `prune`s records for deleted Apps. A stalled reconcile no longer starves heartbeats (heartbeat runs in its own task).

See `fleet/docs/design.md` (architecture) and `fleet/docs/networking.md` (the IP model).
