---
name: dev-workflow
description: Build, test, lint, and commit changes in the darwin-sandboxing repo. Use when compiling, running tests, fixing clippy or rustfmt, regenerating OpenAPI, adding a workspace crate, or preparing a commit — and to stay inside the repo's hard rules (pure Rust, no shell-out, no credentials in code, banned terminology).
compatibility: Requires macOS + the Rust toolchain (rustup). A few dsbx/keg tests need sudo; fleet tests do not.
---

# Dev workflow (darwin-sandboxing)

Pure-Rust cargo workspace: `dsbx`, `keg`, `fleet/crates/{fleet-api,fleet-server,fleet-agent,fleet}`, `fleet/scaletest`, `fleet/examples/09-custom-resource/controller`.

## Commands (prefer the Makefile)

```sh
make release   # cargo build --workspace --release -> target/release/{dsbx,keg,fleet}
make test      # cargo test --workspace
make fmt       # apply rustfmt (standard style)
make lint      # clippy -D warnings + cargo fmt --check
make verify-root  # dsbx/keg tests that need root (Seatbelt/pf/aliases)
make openapi   # regenerate fleet/docs/openapi.yaml from the code
```

For a fast inner loop, build/test a single crate: `cargo build -p fleet-agent`, `cargo test -p fleet-server`.

**The CI gate** (`.github/workflows/ci.yml`, run on PRs) is `cargo fmt --check` + clippy
`-D warnings` + `cargo test --workspace` + a small scale smoke. The tree is kept rustfmt-clean
(standard style) — run `make fmt` before committing.

CI installs the current stable Rust toolchain. When a lint fails only in CI, read the
`rustc` version from the job log and reproduce with `cargo +<version> clippy` (install it
with `rustup toolchain install <version> --profile minimal --component clippy --component rustfmt`).
If a dependency's trait fixes the error type, keep any `result_large_err` allowance local
to the adapter that returns it and explain the trait constraint.

## Before you finish a change

1. `cargo test --workspace` green, `cargo clippy --workspace --all-targets -- -D warnings` clean, and `make fmt` applied.
2. If you changed a resource **schema** (any `fleet-api::kinds` type, e.g. `AppSpec`) or added/removed a built-in kind: run `make openapi` — a test (`committed_openapi_is_up_to_date`) fails otherwise. It is generated from the Rust types via schemars; do **not** hand-edit `openapi.yaml`.
3. If you touched `fleet/examples/*`, the `examples` integration test applies every manifest — keep them valid.

## Adding a workspace crate

Add the path to `members` in the root `Cargo.toml`. Use `version.workspace = true` / `edition.workspace = true` and `<dep>.workspace = true` for shared deps (see `fleet/examples/09-custom-resource/controller/Cargo.toml`).

## Hard rules (see AGENTS.md)

- **Pure Rust, avoid shell-out.** The one intentional exception is the fleet agent `fork+exec`ing the `dsbx` binary — don't merge it in-process.
- **No credentials in code, logs, or commits.**
- **Banned terminology** in code *and* markdown: `kube`/`kubectl`/`k8s`/`etcd`/`CNI`/`pod`/`kubelet`/… — use fleet's own terms (App, replica, Node).
- Match surrounding code style/idioms. **Commit or push only when the user asks.** End commit messages with the `Co-Authored-By: Claude …` line.
