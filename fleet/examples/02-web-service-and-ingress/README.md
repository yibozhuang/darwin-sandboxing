# 02 · Web app — Service + Ingress

An App with `ports` gets a **Service** automatically (its name in cluster DNS), and an
**Ingress** puts a load-balancing gateway in front of it for outside traffic.

```
_shared/httpapp.rs  ── a tiny HTTP server (GET / and /healthz); shared with example 03
Dsbxfile            ── packages it as web:1
02-*.yaml           ── App (ports: 8080) + Ingress
run.sh              ── build → push → deploy → curl it
```

## Run it

```sh
cd 02-web-service-and-ingress && ./run.sh
# -> curl http://127.0.0.1:8080/  ->  "hello from the web App on fleet"
```

## What you get

- **App `web`** — its replica runs the HTTP server. With `ports: [8080]` fleet also
  creates a **Service `web`** whose endpoints track the ready replicas.
- **Ingress `web-in`** — a per-node TCP gateway that load-balances external clients across
  the Service's replicas.

## Single-machine reality (no sudo vs. sudo)

- **No sudo (default):** there is no per-sandbox overlay IP, so the one replica binds the
  **shared host loopback** — reach it directly at `http://127.0.0.1:8080`. The Service
  object exists, but its endpoints are overlay IPs that aren't aliased without root, so
  cross-replica Service discovery and the Ingress gateway don't forward yet, and a second
  replica would collide on the port.
- **With sudo** (`sudo fleet server --agent …`): each replica gets its **own** overlay IP
  and binds `:8080` on it, so you can scale to many replicas, the Service endpoints are
  real routable IPs, `web.fleet` resolves to them, and the Ingress load-balances across
  them. This is the full model in [../docs/networking.md](../../docs/networking.md).
