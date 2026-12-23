<!-- SPDX-License-Identifier: MIT -->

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
- Docs: `fleet/docs/{design.md,networking.md,secrets.md,api.md,cli.md,ui.md,roadmap.md,openapi.yaml}`. Examples: `fleet/examples/` (00–10 + `up.sh`/`down.sh`).
- `fleet/ui` is the web dashboard — the **one non-Rust part of the repo** (React +
  TypeScript), built by `make ui` and compiled into the `fleet` binary. Its API types are
  *generated* from `docs/openapi.yaml`, which is generated from the Rust types, so a Rust
  change breaks `tsc`. It is **read-only by design** — no create/update/delete anywhere,
  enforced in the API client itself and asserted by a test; don't add a write path (or an
  exec terminal) without reading [`fleet/docs/ui.md`](fleet/docs/ui.md) first.

## Build / test / lint

```sh
make release      # cargo build --workspace --release  -> target/release/{dsbx,keg,fleet}
make test         # cargo test --workspace  (unit + integration)
make fmt          # apply rustfmt (standard style — run before committing)
make lint         # clippy -D warnings + cargo fmt --check
make check        # lint + test  (the CI gate)
make openapi      # regenerate fleet/docs/openapi.yaml from the code (schemars); a test
                  # asserts it's up to date. NOT a CLI command.
make ui           # build the web dashboard (fleet/ui -> fleet/ui/dist); needs node.
                  # Run before `make release` or the binary ships a placeholder page.
make ui-check     # the dashboard's gate: generated types current + tsc + eslint + vitest
make ui-dev       # dashboard dev server on :5173, proxying /api to a local control plane
```

**The CI gate (`.github/workflows/ci.yml`) is `cargo fmt --check` + `clippy -D warnings` +
`cargo test --workspace` + a small scale smoke — keep those green.** The tree is kept
rustfmt-clean (standard style), so run `make fmt` before committing. Some dsbx/keg tests need
root (`make verify-root`); fleet tests don't.

**node is needed only by `make ui`.** `cargo build`/`cargo test` work with no npm
installed — `fleet-server/build.rs` writes a placeholder page when `fleet/ui/dist` is
absent. The dashboard has its own CI job so it never slows the Rust gate. If you change a
Rust type that the API serves, run `make openapi` **and** `npm run gen:api` in `fleet/ui`,
or the `web-ui` job fails on stale generated types.

## Hard rules / conventions

- **Always make the smallest correct diff.** Prefer the simplest solution that fits the
  existing code. Review every changed line and remove anything you can't justify by the
  request, a focused regression test, or a required check. Keep unrelated fixes, cleanup,
  and speculative abstractions out of the change.
- **Pure Rust for our own logic** — the tools' behaviour lives in Rust, not in scripts.
  Shelling out to a **platform tool macOS exposes no stable API for** is normal and already
  widespread: `pfctl`, `ifconfig`, `dscl`, `launchctl`, `hostname`, `lipo`. Two deliberate
  `fork+exec`s of our own binaries:
    * the fleet agent execs **`dsbx`** (which double-forks, so sandboxes outlive the agent) —
      don't "fix" this into an in-process merge;
    * the agent execs **`fleet-sekeyd`**, a small CryptoKit helper, as a long-lived
      co-process over a pipe. A persistent Secure Enclave key is reachable *only* through
      CryptoKit (Swift): Security.framework cannot export an SE key, keychain persistence
      needs a restricted entitlement, and CryptoKit's own path is private SPI underneath.
      Keeping it a separate binary is what keeps `fleet` itself pure Rust. It must stay
      **persistent** — spawn-per-operation doubles ECDH from 4.5ms to 9ms.
      See `fleet/docs/secrets.md`.
- **No credentials in code, ever.** Never log or commit them.
- **Do not add automatic migrations.**
- **This repo knows nothing about who deploys it.** Comments, docs, tests and examples
  describe the *system*, never a particular installation. Concretely, don't write:
    * a **specific deployment** — its topology, device names, operator identity,
      private network domain, or an IP or hostname observed in use;
    * a **specific workload** — Python, HuggingFace, MLX, Open WebUI, Postgres — where the
      point is generic. Say "a workload that resolves its cwd at startup", not "MLX".
  Use neutral placeholders: `node-a`, `laptop-a`, `web:1`, `app-000`.
  The same rule as the layering one below: a lower layer must not assume its caller. A
  comment that names one deployment is stale the moment there are two, and it reads as
  though the code only works for that one.
- **Layering**: `dsbx` comments never mention `keg`/`fleet`; `keg` comments never mention
  `fleet`. Each layer is usable without the ones above it, and its comments should show that.
- Match the surrounding code's style, comment density, and idioms. DO NOT commit / push code without asking.
- **Licensing:** `make headers` adds missing license-only MIT SPDX headers to authored
  files; generic copyright metadata lives centrally in `REUSE.toml`. Generated and
  uncommentable files use explicit annotations or `.license` sidecars; preserve upstream
  notices for third-party material. Run `make oss-check` and see `CONTRIBUTING.md` before
  publishing a release.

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
  <ns>:<tok>` tenants (namespace-scoped). mTLS via `fleet gen-certs` / `--tls-*`. **Nodes
  carry no shared token** — each authenticates by its own per-node certificate (CN = node
  name, issued at join via CSR + one-time join ticket); a valid node CN *is* the node
  credential. The `flt_node_…` token survives only as a CA-pin artifact for `bootstrap
  agent`, not an API credential.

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
- **Secure Enclave** keys are *not* keychain items: generation hands back an opaque blob you
  store yourself (`dataRepresentation`), the SEP keeps the key, and reload costs 0.19ms — so a
  root launchd daemon needs no keychain access at all (verified as root). The SEP is a single
  coprocessor: P-256 ECDH is **4.4ms and does not parallelize** (8 threads = same throughput,
  ~228 ops/s), so treat it as a serialized per-machine resource. See `fleet/docs/secrets.md`.
- **macOS sockets are dual-stack by default** (`net.inet6.ip6.v6only = 0`), so a socket bound
  to `[::]` also receives IPv4 on *every* address on the machine. Go's
  `net.Listen("tcp", ":p")` and Node's `server.listen(p)` both do exactly that, so anything
  reasoning about "which address is this bound to" must handle the IPv6 wildcard or it has
  handled nothing. Pin a dual-stack wildcard with the v4-mapped form (`::ffff:a.b.c.d`).
  Darwin's `AF_INET6` is **30**, not Linux's 10.
- **Seatbelt cannot restrict *which address* a socket binds** — its `network-bind` filter takes
  only `*` or `localhost` as a host, and `localhost` means *any* address the machine holds
  (measured: it permits binding the LAN address), so it is useless as a restriction. **Ports
  it can restrict** — but per-port denies don't enforce anything, since any port left off is
  still claimable on a neighbour's address. So the bind is removed instead: pre-bind the
  declared ports before applying the profile, hand the sockets over, and emit a blanket
  `(deny network-bind)`. Re-allow `(local unix-socket)` — the blanket form takes `AF_UNIX`
  with it, and write rules already bound where a unix socket may exist. The dylib rewrite is
  still cooperative and is compatibility only; don't describe it as isolation. Measured
  limits behind these choices: `*:0` is rejected outright and port ranges don't parse, and a
  profile stops compiling between 4096 and 8192 port filters (~230 ms at 4096).
- **A source address can be set without `bind()`** — `connectx` (`sae_srcaddr`) for connect,
  an `IP_PKTINFO` cmsg for datagrams. Both work under a blanket `network-bind` deny, where
  `bind` returns EPERM; that is what makes the deny above affordable. A datagram pinned by
  cmsg leaves the socket unbound, so `getsockname` reports `0.0.0.0` — measure a pinned
  source at a *receiver*, never with `getsockname`.
- A **unix socket is reached by a *network* rule, not a file rule**: a sandbox that can
  neither stat nor list a socket path can still `connect()` to it, so blanket network
  access would reach every daemon socket on the host. dsbx brings sockets under the same
  allowed set as files; DNS (mDNSResponder) is the one always-permitted exception.
- **pf cannot key source translation on identity, three ways.** `nat ... user`,
  `pass out ... nat-to` and `binat ... user` are all **rejected by macOS's parser**;
  `nat ... tagged` parses but never matches, because NAT runs *before* the outbound filter
  that would set the tag. `nat`/`rdr` on a destination or port do work, including on a `utun`.
  Attribution therefore comes from `libproc` — see `fleet-agent::flowattr`.
- **pf state carries no uid — but it carries the RULE INDEX, and that is enough.** A state
  entry records which rule created it, pf *can* match `user` on the way out, and state
  outlives the socket. So one `pass out … user <uid> keep state label "fleetid-<uid>"` per
  sandbox turns a rule index into an identity that survives a socket closing — the only way to
  attribute a datagram from a workload that sent it and exited (0/30 attributable before,
  10/10 after). Read the state with `pfctl -vvss`: the `rule N` field is **not** always on the
  line after the header, because a TCP state prints a sequence-number line in between. See
  `fleet-agent::pfstate`.
- **Do not cache a pf-state snapshot for a lookup that MISSED.** A snapshot cannot contain a
  flow created after it was taken, so trusting it for a miss makes every new flow invisible
  until it expires — measured as exactly half of a run of datagrams going unattributed,
  alternating either side of the snapshot. Cache hits, re-read on misses.
- **pf sections are ordered, and getting it wrong disables everything.** Translation
  (`nat`/`rdr`) must precede every filter rule; pf rejects the **whole ruleset** otherwise.
  Appending a redirect to the end of `/etc/pf.conf` — after the filter anchors already there
  — therefore reads as "policy applied" while enforcing nothing at all. Splice into the
  section instead (`netpolicy::compose`), and note that `nat-anchor`/`rdr-anchor`/
  `scrub-anchor` belong *before* your rules while plain `anchor` starts the filter section.
- **`/etc/hosts` is read in-process, not by mDNSResponder** (measured). A chrooted process
  resolving a name gets the answer from the chroot's own `/etc/hosts`, and it beats live DNS.
  So a chroot would be enough to give a process a private name→address map — except that a
  chroot cannot run a dynamically linked binary at all; see below.
- **A chroot cannot host a dynamically linked binary, and the reason is not the 6 GB.**
  `/usr/lib/libSystem.B.dylib` **does not exist on disk** — the dyld shared cache is the only
  copy, so the chroot must contain it. Copying it is cheap and easy (5.4 GB of arm64e caches
  in 4 s; per-sandbox roots can then be hardlinks, since they all sit on the Data volume). The
  copy is not the problem: the kernel refuses to map it.
  ```
  dyld cache '(null)' not loaded: syscall to map cache into shared region failed
  ```
  The shared region is a machine-global singleton already holding the system's own cache, and
  a *copy* is a different file. `DYLD_SHARED_CACHE_DIR` gets dyld to find it and changes
  nothing; `DYLD_SHARED_REGION=private` and `=avoid` do not help either (and avoiding the
  cache is useless anyway — there is no on-disk libSystem to fall back to). Mapping the
  *same* file would work, but that needs a hardlink or bind mount, and the cache is on the
  Preboot volume while any sandbox root is on Data — hardlinks are within-volume, and macOS
  has no bind mounts. So per-sandbox `/etc/hosts` is unreachable in practice, and with it any
  design that depends on a sandbox resolving names privately.
- **Scoring a `pfctl` parse by its output text is a trap** — the warning banner it always
  prints leaves a blank line, so `head -1` after filtering reads a syntax error as success.
  Use the **exit code**.
