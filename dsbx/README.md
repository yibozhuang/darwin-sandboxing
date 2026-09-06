<!-- SPDX-License-Identifier: MIT -->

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
network — all, **per-port** (`network_ports`), or denied; read blocking
(`--allow-ro`/`--allow-rw` declare the allowed set; `deny_read` narrows further);
**GPU/Metal** access (`allow_gpu`, e.g. for MLX); **process-visibility isolation**
(`hide_processes`); private per-sandbox `$TMPDIR` (`private_tmp`); a hardened
`strict` bundle (hide_processes + no mach-lookup); leak-free UID/GID drop; hard
rlimits (CPU-sec, FDs, stack, nproc, fsize); tree-wide memory + CPU% caps
(live-updatable); background QoS; clean no-orphan teardown.

**Declare an allowed set, or reads are open — and that is load-bearing.** Without
`--allow-ro`/`--allow-rw` a sandbox can read anything the launching user can. Measured, so
it is worth stating concretely rather than as a footnote: an unconfined sandbox read the
operator's `~/.fleet/config.toml`, `0600` and all — file modes stop another *user*, not a
sandbox running as the same one. Whatever credentials that user holds, the workload holds
too. Declaring an allowed set closes it (everything outside is denied), `deny_read` narrows
a specific path, and a per-sandbox `uid` closes it independently. `keg` always passes an
allowed set, so images run under it are confined; a bare `dsbx run` is only as confined as
you made it.

**Privilege drop and where things live.** With `isolation.uid` set, dsbx chowns the private
`$TMPDIR` to that uid before dropping, and stages the injected dylib somewhere the uid can
reach. The second part is not incidental: when dsbx runs as root, root's *own* directories
(`/var/root` is `0750`, `$TMPDIR` is `0700`) are not traversable by anyone else, so a
dropped-uid sandbox cannot read a file inside one however that file is owned — and a dylib
it can't read is skipped by dyld **silently**, unpinning the bind address with no error
anywhere. As root, dsbx therefore keeps both under `/var/db/dsbx/`, root-owned and
search-traversable. Anything *else* you hand a dropped-uid sandbox has to clear the same
bar, on both counts.

**The per-sandbox bind address** (`DSBX_BIND_IP`) has two halves, and only one of them is a
boundary.

*Compatibility:* an injected dylib rewrites a *wildcard* `bind()` to the given IP — both
`0.0.0.0` and `[::]`, since macOS sockets are dual-stack by default and a `[::]` socket would
otherwise take the port on every address on the machine — so many co-located sandboxes share
standard ports without collision. Cooperative by nature: it only redirects a wildcard, and a
process that names an address, or never loads the dylib, is unaffected.

*Enforcement:* `listen_ports`. Set it (even to an empty list) and dsbx binds each declared
port on the sandbox's own address **before** applying the profile, hands the sockets over,
and the profile then denies the process **every** IP bind — its own ports included, declared
or not, on any address. Because Seatbelt checks in the kernel, that holds against a raw
`syscall`, a cleared environment, or a re-exec that sheds the dylib. Read it as exactly what
it says — no `bind` — not as "cannot take a port": `connectx` is a second route and is
covered under *The limit of it* below.

Why all binds rather than a list of ports: Seatbelt's `network-bind` filter accepts only `*`
or `localhost` as a host — and `localhost` means *any* address the machine holds (it permits
binding the LAN address), so **no rule can say "your own address only"**. Denying named
ports would leave every other one free to claim on a neighbour's address. Removing the
operation is the only thing that actually says it, and the sandbox never needed it.

Unix sockets are exempt: a blanket deny takes `AF_UNIX` with it, and where a unix socket may
exist is already decided by the write rules. Outbound is untouched — the interposer pins a
source with `connectx` and `IP_PKTINFO`, neither of which binds.

Costs, in exchange: socket options set before `bind` are lost, `SO_REUSEPORT` multi-acceptor
apps collapse onto one socket, and a workload must **declare** every port it listens on — an
undeclared one now fails closed instead of quietly landing on a wildcard.

**UDP connections:** `connectx` can choose an unheld source port without calling `bind`.
The inbound deny blocks unsolicited datagrams on a disconnected claim; packets from a
connected peer are replies and remain allowed. To prevent connected claims from stealing
an existing wildcard listener's traffic, managed policies deny UDP `SO_REUSEADDR` and
`SO_REUSEPORT` in the kernel. Handed-over UDP sockets have those flags cleared as well.
TCP reuse and normal outbound UDP replies remain available. UDP applications that require
shared ports need an unmanaged policy. `listen_ports` does not restrict source-port choice
for an outbound connection when that port is otherwise unheld; deny outbound networking
entirely if the workload needs none.

The same dylib pins a sandbox's **outbound** source address (`DSBX_BIND_NET`, a CIDR):
traffic to a destination inside that range is sourced from `DSBX_BIND_IP` rather than
whatever the route would pick, so the sandbox's traffic carries its own identity where an
orchestrator's policy can match on it. `connect`, `sendto` and `sendmsg` alike — a datagram
socket often never connects, and covering only `connect` would leave that traffic anonymous.
Deliberately scoped — pinning a source outside that range would put an address with no
return path on the wire and break egress. Cooperative like the bind rewrite, and for the
same reason; a caller that needs the source to be *trustworthy* can enforce it from outside
with pf, which matches on the uid `isolation.uid` assigns and a workload cannot change.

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
