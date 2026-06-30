# darwin-sandboxing

A **sandbox runtime + tooling for macOS**: run any process *bare-metal* (no VM)
with real isolation and CPU/memory control, using **only public macOS APIs** — no
kext, no XNU changes, no special entitlements.

macOS has no namespaces or cgroups, so this is an honest approximation:
confinement via the **Seatbelt** sandbox + UID drop, resources via `setrlimit`
plus reactive (poll-and-signal) caps. Two crates:

- **[`dsbx/`](dsbx/)** — the **runtime** (the runc/containerd analog). Per-process
  Seatbelt sandboxing (fs / network / GPU / process-visibility), rlimit + soft
  CPU/memory caps, a named-sandbox lifecycle (`run`/`exec`/`ps`/`stats`/…), and
  best-effort OCI bundle import. Pure Rust.
- **[`keg/`](keg/)** — the **CLI** (the docker analog). Build a workload into an
  **OCI image**, move it through any registry (a pure-Rust OCI Distribution v2
  client — no `oras`/`skopeo`/`docker`), and run it as a managed container on dsbx.

## Quickstart

```sh
make release

# Run a process sandboxed with the runtime directly:
./target/release/dsbx spec > policy.toml
./target/release/dsbx run -p policy.toml

# …or build + run it as an image with the CLI:
./target/release/keg init
./target/release/keg build -f Dsbxfile
./target/release/keg run myapp:1
```

See [`dsbx/README.md`](dsbx/README.md) for the runtime and policy schema, and
[`keg/README.md`](keg/README.md) for the image/container workflow.

## Layout

```
dsbx/        runtime crate (src, examples, RUNC_PARITY.md)
keg/         image + CLI crate (src, examples)
FINDINGS.md  running dev log — what we learned building on stock macOS
```

## Develop

```sh
make build      # debug build (workspace)
make test       # unit + integration tests
make lint       # clippy -D warnings + rustfmt check
make coverage   # coverage summary
make help       # all targets
```
