# AGENTS.md

Context for coding agents working in this repo. Keep it accurate as things change.

## Skills — load these first

Reusable task playbooks live in [`.agents/skills/`](.agents/skills) (Agent Skills format —
one `SKILL.md` per folder, discovered by `name` + `description`). **At the start of a session,
load them** and consult the one matching your task:

| Skill | Use it when |
|---|---|
| [`dev-workflow`](.agents/skills/dev-workflow) | building, testing, linting, regenerating OpenAPI, committing |
| [`fleet-local-cluster`](.agents/skills/fleet-local-cluster) | running or debugging a local fleet cluster / the examples |
| [`fleet-extend`](.agents/skills/fleet-extend) | adding a resource kind, a custom resource (CRD), or a controller/operator |
| [`keg-images`](.agents/skills/keg-images) | authoring a Dsbxfile; build/push/pull/run images; the local registry |
| [`dsbx-runtime`](.agents/skills/dsbx-runtime) | writing a dsbx policy or working on the sandbox runtime |
| [`fleet-scale-test`](.agents/skills/fleet-scale-test) | running the scale test or reasoning about scale |

**Keep them living:** when you add a feature, change a design, or learn something non-obvious,
update the relevant skill (or add a new one) as part of the same change.

## What this is

`darwin-sandboxing` — three **pure-Rust** tools for running sandboxed processes on bare-metal macOS.
One cargo workspace.

| Tool | Dir | What it is |
|---|---|---|
| **dsbx** | `dsbx/` | A sandbox **runtime** for a bare process. Isolation = Seatbelt/SBPL profile + UID drop + chroot (macOS has no namespaces); resources = `setrlimit` (hard) + reactive poll/signal soft caps for memory & CPU% (no cgroups). Full lifecycle CLI (`run`/`create`/`start`/`exec`/`pause`/`kill`/`state`/`logs`/`stats`/…); native TOML policy + best-effort OCI bundle import. No live checkpoint/restore (needs CRIU, Linux-only). |
| **keg** | `keg/` | A docker-like **image** tool on dsbx: `Dsbxfile` builds, a pure-Rust OCI Distribution v2 client (build/push/pull/run), an image store, containers (`run`/`ps`/`logs`/`exec`), and `keg compose`. |
| **fleet** | `fleet/` | The **orchestrator**: HA Raft control plane + node agent, scheduler + controllers, networking, stateful volumes, health/rollout, mTLS + RBAC, DNS, metrics. Exercised to **5000 nodes on one machine** (`fleet/scaletest`). |

`keg` and `fleet` are **independent** tools that both sit on `dsbx` (their READMEs don't
cross-reference each other).

## Layout

- Workspace members: `dsbx`, `keg`, `fleet/crates/{fleet-api,fleet-server,fleet-agent,fleet}`, `fleet/scaletest`, `fleet/examples/09-custom-resource/controller`.
- `fleet/crates/fleet` is the single `fleet` binary (server / agent / client — one binary, mode by flag). It's HTTP/REST + SSE (axum server, ureq client) — **not gRPC**.
- Docs: `fleet/docs/{design.md,networking.md,api.md,cli.md,roadmap.md,openapi.yaml}`. Examples: `fleet/examples/` (00–10 + `up.sh`/`down.sh`).

## Build / test / lint

```sh
make release      # cargo build --workspace --release  -> target/release/{dsbx,keg,fleet}
make test         # cargo test --workspace  (unit + integration)
make fmt          # apply rustfmt (standard style — run before committing)
make lint         # clippy -D warnings + cargo fmt --check
make check        # lint + test  (the CI gate)
make openapi      # regenerate fleet/docs/openapi.yaml from the code (schemars); a test
                  # asserts it's up to date. NOT a CLI command.
```

**The CI gate (`.github/workflows/ci.yml`) is `cargo fmt --check` + `clippy -D warnings` +
`cargo test --workspace` + a small scale smoke — keep those green.** The tree is kept
rustfmt-clean (standard style), so run `make fmt` before committing. Some dsbx/keg tests need
root (`make verify-root`); fleet tests don't.

## Hard rules / conventions

- **Pure Rust, avoid shell-out.** The one deliberate exception: the fleet agent `fork+exec`s
  the `dsbx` binary (dsbx double-forks so sandboxes outlive the agent). Don't "fix" this
  into an in-process merge — it's intentional.
- **No credentials in code, ever.** Never log or commit them.
- Match the surrounding code's style, comment density, and idioms. DO NOT commit / push code without asking.

## fleet architecture (the essentials)

- **Scale model** (the load-bearing invariant; code comments call it the "scale model"):
  desired state (specs) → Raft, small + low-churn; observed state (status/metrics/logs) →
  in-memory/streamed, **never per-tick to Raft**. Object count scales with **nodes + apps,
  never sandboxes** (an App's placement is one compact map in its status; heartbeats never
  touch Raft). This is what makes 5K×100 work. See `fleet/docs/design.md`.
- **Scheduler**: one **cluster-wide, holistic** policy (bin-pack + resource-balance +
  app-anti-affinity, load-adaptive) — *not* a per-App strategy. Tune with
  `FLEET_SCHED_PACK` / `_BALANCE` / `_SPREAD`.
- **Networking** (L0–L4): per-sandbox IP + a `bind()` interposer, a `utun`+UDP overlay,
  Service/DNS discovery, `NetworkPolicy` (pf), `Ingress`. See `fleet/docs/networking.md`.
- **Agent self-heals**: reconcile starts replicas concurrently + recreates dead sandboxes;
  the heartbeat runs in its own task; `Runtime::prune` GCs stale records. Controllers are
  **leader-gated** (run only on the Raft leader).
- **Auth**: bearer token → `{role, namespace}`. Cluster admin/viewer + `--ns-token
  <ns>:<tok>` tenants (namespace-scoped). mTLS via `fleet gen-certs` / `--tls-*`.

## Running locally

```sh
# fleet: single-machine cluster + the in-cluster registry, then any example
cd fleet/examples && ./up.sh && (cd 01-hello-app && ./run.sh)   # ./down.sh to stop
# a bare single node: `fleet server --agent` (default 127.0.0.1:7070; CLI needs no --server)

keg build -f Dsbxfile && keg run <tag>        # build + run a sandboxed image
dsbx run --policy policy.toml                  # run directly from a TOML policy (cmd is in it)
```

No sudo needed for local dev: without root there's no per-sandbox overlay IP, so apps bind
the **shared host loopback** (`127.0.0.1`). Root/sudo unlocks per-sandbox IPs + overlay +
pf enforcement (the networking examples note where).

## macOS gotchas

- Port **5000 is AirPlay Receiver** — don't bind it (examples use 5001).
- `proc_pid_rusage` CPU time is in **mach ticks (~41.67ns), not nanoseconds**, and
  `mach_timebase_info` uselessly returns 1/1 — dsbx self-calibrates the tick.
- A blanket read-deny of `/` **isn't viable** (it denies the root dir itself, so path
  resolution aborts before `main()`). Read confinement works the other way: deny each
  **top-level entry** and re-allow the minimal system set. dsbx exposes this as one
  model — `--allow-ro`/`--allow-rw` declare the allowed set, everything else is denied,
  and a policy file can only narrow it. `file-read*` does **not** subsume
  `file-read-metadata`, so a read-deny must emit both or existence still leaks.
- Seatbelt matches the **real, symlink-resolved** path (`/tmp`→`/private/tmp`) — canonicalize.
  It does **not** normalize `..` in a *rule*, so a `subpath` containing `..` silently matches
  nothing — a grant built from an unresolved path is inert rather than wrong, but never rely
  on that: check paths before they become rules.
- Canonicalizing a path that **doesn't exist yet** (resolve the nearest existing ancestor,
  re-append the rest) **drops `..` segments** rather than keeping them: `Path::file_name()`
  is `None` for a component ending in `..`, so the walk-up skips it and `a/nope/../../x`
  becomes `a/nope/x` — a *different* location that still compares as inside `a`. Reject `..`
  on the way in; don't try to detect it afterwards.
- A **unix socket is reached by a *network* rule, not a file rule**: a sandbox that can
  neither stat nor list a socket path can still `connect()` to it, so blanket network
  access would reach every daemon socket on the host. dsbx brings sockets under the same
  allowed set as files; DNS (mDNSResponder) is the one always-permitted exception.
