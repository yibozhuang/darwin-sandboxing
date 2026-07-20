# dsbx — a sandbox runtime for macOS

Run a process **bare-metal** (no VM) with isolation and CPU/memory limits, using
**only public macOS APIs** — no kext, no XNU changes, no special entitlements.
A familiar CLI: named sandboxes, a lifecycle, live stats.

macOS has no namespaces or cgroups, so this is an honest approximation:
confinement via the Seatbelt sandbox + UID drop, resources via `setrlimit` plus
reactive (poll-and-signal) caps. Run `dsbx features` for the exact can/can't.

Build from the repo root (`make release`, or `cargo build --release -p dsbx`);
the binary lands at `target/release/dsbx`.

## Quickstart

```sh
# 1. Generate a policy, edit it, run it.
dsbx spec > policy.toml
dsbx run -p policy.toml

# 2. Or run detached and manage it like a container.
id=$(dsbx run -d -p policy.toml)
dsbx ps $id        # processes in the tree
dsbx stats $id     # live tree-wide CPU + memory
dsbx logs $id      # captured output
dsbx update $id --cpu 25 --memory 268435456   # change limits live
dsbx exec $id -- /bin/echo hi                 # run under the same confinement
dsbx kill $id; dsbx delete $id
```

A minimal `policy.toml`:

```toml
command = "/bin/echo"
args = ["hello"]

[isolation]
allow_write = ["/tmp"]      # writes are deny-by-default
allow_network = false       # network/exec also denied by default
# deny_read  = ["~/.ssh"]   # block specific paths (reads are otherwise open)
# uid = 4294967294          # drop privileges (needs sudo)

[limits]
memory_bytes = 536870912    # ~512 MiB (soft, tree-wide)
cpu_percent  = 50           # 50% of one core (soft, tree-wide)
cpu_seconds  = 30           # hard cap (RLIMIT_CPU)
```

`dsbx spec` documents every field. Use `sudo` when a policy sets `uid`/`gid`/`chroot`.

## OCI bundles

dsbx imports the portable subset of an OCI bundle and warns about the Linux-only
fields it ignores (namespaces, cgroups, seccomp, devices, mounts, rootfs):

```sh
dsbx spec --oci > config.json   # OCI config.json
dsbx run -b .                   # reads ./config.json
```

## Commands

`run` · `create` · `start` · `exec` · `state` · `list` · `ps` · `stats` ·
`events` · `logs` · `update` · `pause` · `resume` · `kill` · `delete` · `spec` ·
`profile` · `features`. `state`/`list` take `--json`; `events` streams JSON.
State lives under `$DSBX_ROOT` (default `~/.dsbx/<id>/`).

## What it can and can't do

**Enforced (Seatbelt + public APIs):** filesystem-write / exec confinement;
network — all, **per-port** (`network_ports`), or denied; **per-sandbox bind address**
(`DSBX_BIND_IP` — an injected dylib rewrites `bind(0.0.0.0)` to a given IP, so many
co-located sandboxes share standard ports without collision); read blocking
(`--allow-ro`/`--allow-rw` declare the allowed set; `deny_read` narrows further);
**GPU/Metal** access (`allow_gpu`, e.g. for MLX); **process-visibility isolation**
(`hide_processes`); private per-sandbox `$TMPDIR` (`private_tmp`); a hardened
`strict` bundle (hide_processes + no mach-lookup); leak-free UID/GID drop; hard
rlimits (CPU-sec, FDs, stack, nproc, fsize); tree-wide memory + CPU% caps
(live-updatable); background QoS; clean no-orphan teardown.

**Not possible on macOS:** true namespaces (no private PID/mount/net view — but
`hide_processes` blocks process *visibility*, the closest approximation); hard
memory/CPU ceilings (ours are reactive — a process can briefly exceed); chroot
(works but impractical); checkpoint/restore (needs CRIU). So `dsbx` is a strong
confinement + resource-control runtime, not a full namespace-isolated container
runtime. Run `dsbx features` for the exact matrix.

## OCI images ([`keg`](../keg/README.md))

The companion `keg` tool is the **CLI** over dsbx: build a workload
into an **OCI image**, move it through any registry, and run it as a managed
container — `build`/`push`/`pull`/`run`/`ps`/`logs`/… — implementing the OCI
Distribution v2 protocol, image format, and TLS in **pure Rust** (no
external tooling, no shell-out). Images can be **self-contained** (ship
their own runtime so `pull && run` needs zero host setup); large assets like model
weights are fetched at run time and kept out of the image. See
[`keg/README.md`](../keg/README.md) — it's how you'd publish a sandboxed local LLM
others can `keg run <ref>`.

## Source layout

`policy.rs` (schema) · `sandbox.rs` (SBPL) · `spawn.rs` (fork→sandbox→exec) ·
`monitor.rs` (tree caps, signals, accounting) · `daemon.rs` (detached supervisor) ·
`state.rs` (registry) · `oci.rs` (bundle import) · `interpose.rs` (embeds + injects the
`bind()` interposer, built from `bindshim.rs` by `build.rs`) · `sys.rs` (FFI) ·
`main.rs` (CLI).

Build/test targets are in the root [`Makefile`](../Makefile) (`make build`,
`make test`, `make lint`, `make coverage`).
