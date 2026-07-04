# 10 · RBAC — admin vs viewer tokens

Access control is by **bearer token → role**. Configure tokens when starting the server:

```sh
fleet server --token <admin-token> --viewer-token <viewer-token> …
```

- **admin token** (`--token`, or `$FLEET_TOKEN` for the CLI) — full access.
- **viewer token** (`--viewer-token`, repeatable) — **GET only**; any mutation is `403`.
- **no / unknown token** (when tokens are configured) — `401`.
- `/healthz`, `/metrics`, `/raft/*` are always open.

```sh
cd 10-rbac && ./run.sh
```

`run.sh` starts its own tokened server (the shared dev cluster is open) and shows:

```
no token,     GET  /api/v1/apps  -> 401
viewer token, GET  /api/v1/apps  -> 200   (reads allowed)
viewer token, POST /api/v1/apps  -> 403   (viewer can't write)
admin token,  POST /api/v1/apps  -> 201   (admin writes)
bad token,    GET  /api/v1/apps  -> 401
open,         GET  /healthz      -> 200   (always open)
```

The CLI sends the token via `$FLEET_TOKEN`. Pair with mTLS
(`--tls-cert/--tls-key/--tls-client-ca`) for transport auth; finer-grained per-kind/verb
roles + client-cert identities can layer on top.
