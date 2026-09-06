<!-- SPDX-License-Identifier: MIT -->

# 04 · Stateful workload — persistent volume

`volumes` gives each replica a **stable per-replica host directory** that survives a
restart or a reschedule back to the same node. Its path is injected as
`$FLEET_VOLUME_<NAME>` and (because `env: DATA_DIR` is set) as `$DATA_DIR` — a real
Postgres would point `$PGDATA` at it.

```sh
cd 04-stateful-database && ./run.sh
```

`run.sh` deploys the "db", shows **boot #1 / 1 record**, then restarts the replica and
shows **boot #2 / 2 records** — proving the volume persisted across the restart:

```
[db-0] boot #1 — data dir …/default~db-db-0/data (persists across restarts)
[db-0] total records persisted: 1
… restart …
[db-0] boot #2 …
[db-0] total records persisted: 2
```

The volume lives at `$FLEET_VOLUME_ROOT/<ns>~<app>-<replica>/<name>` (default
`~/.fleet/volumes`) — namespaced, so same-named Apps in different namespaces never
share a directory. A replica is **sticky to its node** (node-local storage): if that
node dies, the data is gone (like a local disk) and the scheduler emits a
`StatefulReplicaMoved` warning — replicate at the app layer for HA (see example 07).

Every declared volume also gets a `Volume` object named `<app>.<volume>`
(`fleet get volumes` shows its phase + owning app) tracking its lifecycle. **Deleting
the App reclaims the data** by default; set `source: { managed: { reclaim: retain } }`
on the mount to keep it
instead — the Volume turns `Released`, the dirs stay, and recreating the App rebinds
them (`fleet delete volume db.data -n <namespace>` reclaims for real). Scale-down and
restarts never delete data.
