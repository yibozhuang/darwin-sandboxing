# darwin-sandboxing

Run and orchestrate workloads on macOS **bare-metal** (no VM) with real isolation and
resource control, using **only public macOS APIs** — no kext, no XNU changes, no special
entitlements. Pure Rust, top to bottom.

macOS has no namespaces or cgroups, so this is an honest approximation: confinement via
the **Seatbelt** sandbox + UID drop, resources via `setrlimit` plus reactive
(poll-and-signal) caps. Three layers:

- **[`dsbx/`](dsbx/)** — the **runtime**. Per-process Seatbelt sandboxing (fs / network /
  GPU / process-visibility), rlimit + soft CPU/memory caps, a named-sandbox lifecycle
  (`run`/`exec`/`ps`/`stats`/…), and best-effort OCI bundle import.
- **[`keg/`](keg/)** — the **image CLI**. Build a workload into an **OCI image**, move it
  through any registry (a pure-Rust OCI Distribution v2 client — no external tooling), and
  run it as a managed sandbox on dsbx.
- **[`fleet/`](fleet/)** — the **orchestrator**. Deploy apps across many Macs with a
  Kubernetes-like experience: scheduling, per-sandbox networking + overlay, services + DNS,
  health, rollouts, persistent volumes, Raft HA, mTLS. Built for 5K+ nodes.

**dsbx** is the foundation; **keg** and **fleet** are independent tools built on it — use
keg to package and run images on one machine, or fleet to orchestrate workloads across
many. Each stands alone; pick the layer you need.

## Quickstart

```sh
make release

# 1. Runtime only — sandbox a process directly:
./target/release/dsbx spec > policy.toml
./target/release/dsbx run -p policy.toml

# 2. Image workflow — build + run a workload as an image:
./target/release/keg init
./target/release/keg build -f Dsbxfile
./target/release/keg run myapp:1

# 3. Orchestrator — deploy across a (here, single-machine) cluster:
./target/release/fleet server --agent &
echo 'kind: App
metadata: { name: web }
spec: { image: myapp:1, replicas: 3, ports: [8080] }' | ./target/release/fleet apply -f -
./target/release/fleet get apps
```

## Where to look

| I want to… | Read |
|---|---|
| Sandbox a process / write a policy | [`dsbx/README.md`](dsbx/README.md) |
| Build + ship + run an image | [`keg/README.md`](keg/README.md) |
| Orchestrate a fleet of Macs | [`fleet/README.md`](fleet/README.md) |
| The orchestrator's REST API / CLI | [`fleet/docs/`](fleet/docs/) |
| Architecture + networking model | [`fleet/DESIGN.md`](fleet/DESIGN.md), [`fleet/NETWORKING.md`](fleet/NETWORKING.md) |

## Layout

```
dsbx/              runtime crate (Seatbelt sandbox, lifecycle, OCI import)
keg/               image + registry CLI
fleet/
  crates/
    fleet-api      resource envelope, kinds, store trait, client helpers
    fleet-server   apiserver, scheduler, controllers, Raft, DNS, metrics
    fleet-agent    node reconcile loop, dsbx runtime, overlay, health, pf
    fleet          the CLI + server/agent entrypoints
  docs/            REST API (OpenAPI), CLI reference
```

One Cargo workspace: `cargo build -p keg` stays lean (heavy server deps are pulled only
by the fleet crates).

## Develop

```sh
make build      # debug build (workspace)
make test       # unit + integration tests
make lint       # clippy -D warnings + rustfmt check
make coverage   # unit-test line coverage summary (needs cargo-llvm-cov)
make help       # all targets
```

Some tests need root (network overlay, pf, loopback aliases) and are `#[ignore]` by
default; run them with `sudo -E cargo test -- --ignored`.
