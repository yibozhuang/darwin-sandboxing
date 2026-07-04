# darwin-sandboxing

Run and orchestrate workloads on macOS **bare-metal** with isolation and
resource control.

macOS has no namespaces or cgroups, so this is an honest approximation: confinement via
the **Seatbelt** sandbox + UID drop, resources via `setrlimit` plus reactive
(poll-and-signal) caps. Three layers:

- **[`dsbx/`](dsbx/)** — the **runtime**. Per-process Seatbelt sandboxing (fs / network /
  GPU / process-visibility), rlimit + soft CPU/memory caps, a named-sandbox lifecycle
  (`run`/`exec`/`ps`/`stats`/…), and best-effort OCI bundle import.
- **[`keg/`](keg/)** — the **image CLI**. Build a workload into an **OCI image**, move it
  through any registry (a pure-Rust OCI Distribution v2 client — no external tooling), and
  run it as a managed sandbox on dsbx.
- **[`fleet/`](fleet/)** — the **orchestrator**. Deploy apps across many Macs
  scheduling, per-sandbox networking + overlay, services + DNS,
  health, rollouts, volumes, Raft HA, mTLS.

**dsbx** is the foundation; **keg** and **fleet** are independent tools built on it — use
keg to package and run images on one machine, or fleet to orchestrate workloads across
many. Each stands alone; pick the layer you need.

## Install

Download the latest release — a **universal** macOS binary (Apple Silicon + Intel):

```sh
VERSION=v0.1.0
curl -fsSL "https://github.com/yibozhuang/darwin-sandboxing/releases/download/$VERSION/darwin-sandboxing-$VERSION-macos-universal.tar.gz" | tar -xz
sudo install "darwin-sandboxing-$VERSION-macos-universal/"{dsbx,keg,fleet} /usr/local/bin/
dsbx --version && keg --version && fleet --version
```

Binaries fetched this way (curl + tar, not a browser download) are not quarantined by
Gatekeeper. Prefer to **build from source**? See [Develop](#develop) — outputs land in
`./target/release/`.

## Quickstart

```sh
# 1. Runtime only — sandbox a process directly:
dsbx spec > policy.toml
dsbx run -p policy.toml

# 2. Image workflow — build + run a workload as an image:
keg init
keg build -f Dsbxfile
keg run myapp:1

# 3. Orchestrator — deploy across a (here, single-machine) cluster:
fleet server --agent &
echo 'kind: App
metadata: { name: web }
spec: { image: myapp:1, replicas: 3, ports: [8080] }' | fleet apply -f -
fleet get apps
```

## Where to look

| I want to… | Read |
|---|---|
| Sandbox a process / write a policy | [`dsbx/README.md`](dsbx/README.md) |
| Build + ship + run an image | [`keg/README.md`](keg/README.md) |
| Orchestrate a fleet of Macs | [`fleet/README.md`](fleet/README.md) |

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

## Develop

```sh
make release    # optimized build -> ./target/release/{dsbx,keg,fleet}
make build      # debug build (workspace)
make test       # unit + integration tests
cargo clippy --workspace --all-targets -- -D warnings
make coverage   # unit-test line coverage summary (needs cargo-llvm-cov)
make help       # all targets
```

Some tests need root (network overlay, pf, loopback aliases) and are `#[ignore]` by
default; run them with `sudo -E cargo test -- --ignored`.

**CI/CD** ([`.github/workflows/`](.github/workflows)): every PR runs clippy (`-D warnings`),
the workspace tests, and a modest fleet scale smoke. Pushing a tag (`vX.Y.Z`) builds the
universal binaries and publishes them to a GitHub Release. The code is **hand-formatted**
(not rustfmt-default) — don't `cargo fmt` the tree.
