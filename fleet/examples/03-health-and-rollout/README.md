<!-- SPDX-License-Identifier: MIT -->

# 03 · Health checks + safe rolling updates

`health` makes the agent probe each replica; `max_unavailable` bounds a rolling update.

```sh
cd 03-health-and-rollout && ./run.sh
```

`run.sh` builds two versions of the app (`api:1` = v1, `api:2` = v2), deploys v1, checks
its health endpoint, then rolls to v2:

```
/healthz -> ok
GET /    -> api v1
… rolling update to api:2 …
GET /    -> api v2
```

## How it works

- **Probe.** `health: { port, path, failure_threshold }` — the agent connects to each
  replica (TCP, or an HTTP GET of `path` expecting 2xx). Only passing replicas are counted
  ready and get their Service endpoint; a replica that fails `failure_threshold` times in a
  row is restarted (self-heal). Without a `path` it's a plain TCP-connect check.
- **Rolling update.** Change `image` and re-apply. The **control plane** decides which
  replicas may be recreated — it publishes the list as `status.rolling` and the agents
  execute it — keeping at most `max_unavailable` down at once **across the cluster**, and
  only advancing as new replicas pass their health check. So a bad image can't take the
  whole App down, and three nodes don't each independently spend the budget.
  `fleet rollout status api` shows how far it has got.
- **No dip in capacity.** `max_surge: 1` with `max_unavailable: 0` places an extra replica
  and waits for it to pass its health check *before* an outdated one goes down, so the App
  never serves fewer than `replicas`. The extra replica is withdrawn when the roll ends.
- **Canary.** `canary: 25` advances the roll to a quarter of the replicas and holds there;
  `fleet rollout promote api` releases the rest, `fleet rollout pause api` stops it where it
  is. Re-applying the manifest re-arms the gate — a new spec is a new rollout.
  See [../../docs/cli.md](../../docs/cli.md#rolling-updates).

> On a single machine with no sudo the probe targets `127.0.0.1` (where the replica binds);
> with sudo it targets each replica's own per-sandbox IP, so many replicas roll independently.
