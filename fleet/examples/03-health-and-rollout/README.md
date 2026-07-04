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
- **Rolling update.** Change `image` and re-apply: the agent replaces replicas keeping at
  most `max_unavailable` down at once, and only advances as new replicas pass their health
  check — so a bad image can't take the whole App down.

> On a single machine with no sudo the probe targets `127.0.0.1` (where the replica binds);
> with sudo it targets each replica's own per-sandbox IP, so many replicas roll independently.
