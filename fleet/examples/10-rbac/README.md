<!-- SPDX-License-Identifier: MIT -->

# 10 · RBAC — roles + namespace multi-tenancy

Access control is by **bearer token → principal**. A principal has a role and, optionally,
a **namespace scope** (for multi-tenancy). Configure tokens when starting the server:

```sh
fleet server \
  --token <admin-token> \            # cluster admin: full access, all namespaces
  --viewer-token <viewer-token> \    # cluster viewer: GET-only, all namespaces (repeatable)
  --ns-token team-a:<token> \        # TENANT: full read/write in team-a ONLY (repeatable)
  --ns-token team-b:<token>
```

- `/healthz`, `/metrics`, `/raft/*` are always open. `$FLEET_TOKEN` is how the CLI sends one.

```sh
cd 10-rbac && ./run.sh
```

## Roles (cluster-wide tokens)

```
no token,  GET  /api/v1/apps  -> 401
viewer,    GET  /api/v1/apps  -> 200   (reads)
viewer,    POST /api/v1/apps  -> 403   (read-only)
admin,     POST /api/v1/apps  -> 201   (writes)
```

## Multi-tenancy (namespace-scoped tokens)

A `--ns-token team-a:…` is a **tenant**: full read/write inside `team-a`, and `403`
everywhere else. Isolation is enforced on the request's namespace — from the path
(`/api/v1/apps/<ns>/<name>`, `/api/v1/apps/<ns>`) or `?namespace=<ns>` — so a tenant can't
reach another namespace or run a cluster-wide (all-namespaces) query.

```
tenant-a, create App in team-a   -> 201   (own namespace)
tenant-a, list team-a            -> 200
tenant-a, create App in team-b   -> 403   (not your namespace)
tenant-a, list ALL namespaces    -> 403   (cluster-wide denied)
tenant-b, read team-a's App      -> 403   (other tenant isolated)
admin,    read team-a's App      -> 200   (cluster admin sees all)
```

Tenants create through the **namespaced** collection route
(`POST /api/v1/<plural>/<namespace>`) so the namespace is authoritative from the URL — a
tenant can't smuggle a different namespace in the body. Pair with mTLS
(`--tls-cert/--tls-key/--tls-client-ca`) for transport auth; client-cert-CN identities can
layer on top.
