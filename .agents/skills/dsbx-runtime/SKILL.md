---
name: dsbx-runtime
description: Sandbox a process with dsbx and understand its runtime on macOS. Use when writing a dsbx TOML policy, running or inspecting a sandbox, working on the isolation/resource-control code, or debugging behavior that stems from macOS limits (mach-tick CPU accounting, symlink path matching, read confinement, Seatbelt, rlimits).
compatibility: macOS only (Seatbelt/SBPL, mach APIs). Creating utun/pf/aliases needs sudo; running a plain sandbox does not.
---

# dsbx runtime (sandbox on stock macOS)

dsbx runs a bare process under a Seatbelt sandbox + UID drop + chroot, with resource control,
using only public macOS APIs (no kext/XNU/VM). Full command + feature surface:
[`references/dsbx-features.md`](references/dsbx-features.md).

## Run / inspect

```sh
dsbx run --policy policy.toml         # foreground (source: --policy TOML | --bundle | --oci)
dsbx run --policy policy.toml --detach
dsbx list | state <id> --json | ps <id> | logs <id> | stats <id>
dsbx pause|resume|kill|delete <id>    dsbx exec <id> <cmd>    dsbx spec | features
```

The command + capabilities live in the **TOML policy** (`dsbx spec` emits one). keg generates
these policies from Dsbxfiles.

## The model (and its ceiling)

- **Isolation** = a Seatbelt/SBPL profile (write / network / exec confinement) + UID drop +
  chroot. macOS has **no namespaces**, so this is *enforcement* isolation on a shared kernel —
  container-grade, not VM-grade.
- **Resources**: `setrlimit` (CPU-seconds, FDs, stack) is a **hard** cap; memory and CPU% have
  **no public hard cap** (no cgroups) → reactive poll-and-signal **soft** caps.
- **Detachment**: dsbx double-forks + `setsid` so a sandbox reparents to launchd and outlives
  its launcher (this is why the fleet agent fork+execs dsbx rather than running it in-process).

## macOS pitfalls (these cost real time)

- **CPU time from `proc_pid_rusage` is in mach ticks (~41.67ns = 125/3), not nanoseconds**, and
  `mach_timebase_info` uselessly returns 1/1 (via libc and hand-rolled extern). dsbx **calibrates
  the tick against itself** (`sys::calibrate_cpu_unit`); don't reintroduce a raw-ns comparison.
- **Deny-by-default reads are not viable**: a dynamically-linked binary aborts before `main()`
  (silent SIGABRT) because dyld needs broad reads — and denying `(subpath "/")` fails the same
  way (it denies the root dir, killing path resolution). **Read confinement works by denying each
  top-level entry** and re-allowing the minimal system set. ONE model: `--allow-ro`/`--allow-rw`
  (argv only) declare the allowed set; everything else is denied, content AND existence. A policy
  file can only narrow (`deny_read`, or `allow_write` inside the set) — never widen, so a policy
  you didn't author can't escape. Declaring a set is what switches confinement ON; a bare
  `dsbx run --policy` stays unconfined (you wrote that policy). A read-deny must emit
  `file-read-metadata` too — `file-read*` doesn't cover it, else existence still leaks.
- **Unix sockets are governed by network rules, not file rules.** Verified: with the path
  denied (stat + readdir both fail) a sandbox still dials the socket. So `allow_network`
  alone would reach any daemon socket on the host. Sockets follow the same allowed set as
  files; mDNSResponder is always permitted or DNS — and every networked workload — breaks.
- **Seatbelt matches the real, symlink-resolved path** (`/tmp`→`/private/tmp`, `/var`→`/private/var`).
  Canonicalize every allow-rule and the exec literal before emitting SBPL, or exec silently fails (rc 127).
- **`bind()` interposer** (per-sandbox IPs): call `bind()` *directly* in the replacement (not
  `dlsym(RTLD_NEXT)` → infinite loop); rewrite only *wildcards*, never a specific address. Works
  because macOS routes bind through libSystem; SIP only strips injection for `/usr/bin` system
  binaries, never user binaries.
- **The IPv6 wildcard is the load-bearing case, not an extra.** macOS is dual-stack by default
  (`net.inet6.ip6.v6only = 0`), so `[::]` also takes IPv4 on *every* address — and Go
  (`net.Listen("tcp", ":p")`) and Node (`server.listen(p)`) both bind `[::]`. Pin a dual-stack
  wildcard to `::ffff:<v4>`; only an `IPV6_V6ONLY` socket needs a real v6 address (a v4-mapped
  bind fails on one). Darwin's `AF_INET6` is **30**, not Linux's 10.
- **Seatbelt cannot pin a bind to an address** — `(local ip "1.2.3.4:*")` is rejected outright
  ("host must be * or localhost"), and `localhost` is not loopback-scoped: it permits binding
  the machine's LAN address, so it restricts nothing. Ports *are* enforceable
  (`(local ip "*:8080")`) — but per-port denies are **not** how this is enforced, because any
  port left off the list is still claimable on a neighbour's address. Instead: `listen_ports`
  (an `Option`) pre-binds the declared ports on the sandbox's own address before the profile
  is applied, hands the descriptors over, and the profile emits a blanket
  `(deny network-bind)`. The workload never binds at all. The dylib rewrite remains
  compatibility only — the kernel check is the boundary, which is why it survives a raw
  syscall or a stripped injection.
- **A `listen_ports` entry may name two ports.** `8080` means reached and bound on the same
  port; `{ port = 8080, bind = 20000 }` means callers use 8080 while the socket sits on
  20000. Whatever routes traffic in is then responsible for redirecting `port` to `bind`. The
  Seatbelt inbound allow-list follows the **bind** port, or the kernel refuses to deliver to
  the socket just handed over.
- **`listen_mode` decides how the process gets those sockets**, and the default is the strong
  one:
  * `handover` (default) — dsbx binds them and passes the descriptors; the profile denies
    **every** bind. Requires the interposer to be in the process to receive them, so a
    workload whose entrypoint is SIP-protected **cannot listen at all** (measured:
    `bind 0.0.0.0:8080 failed: Operation not permitted`). That is the mode's one real limit.
  * `self` — the process binds for itself and the profile allows **only** its listed ports,
    verified in both directions (granted port binds, the next returns `EPERM`, and with no
    grant even the granted one is refused). dsbx does **not** pre-bind here: a reservation on
    the sandbox's own address would beat the process's wildcard bind on most-specific match,
    and traffic would pile up on a socket nobody reads.
    Seatbelt cannot filter a bind by *address*, so this permits the wildcard — only give a
    sandbox ports nothing else on the machine uses, or it collects a neighbour's traffic.
- **Pin EVERY connect path, not just `connect`.** The interposer covers `bind`, `connect`,
  `connectx`, `sendto` and `sendmsg`. `connectx` was missed originally and it broke real
  traffic: macOS's own `nc` uses it, so its source went unpinned and the node's anti-spoof
  pf rule dropped it — silently, since `block drop` sends no RST. If you add a send path,
  pin it or it fails closed in the most confusing way available.
- **Never probe the network with `curl`/`nc` from inside a sandbox.** They are SIP-protected,
  so `DYLD_INSERT_LIBRARIES` is stripped, the interposer never loads, and their traffic is
  dropped by the anti-spoof rule — you end up measuring SIP, not what you aimed at. Probe
  with a non-SIP binary (dsbx has `__tcpprobe` for exactly this). Also note `fleet exec`
  returns its OWN exit status, not the inner command's, and `nc -z` exits 0 on timeout — so
  read printed output, never exit codes.
- **A bind deny does NOT stop `connectx` from claiming a port.** `connectx` carries a source
  *port* and Seatbelt classes it as `network-outbound`, so `(deny network-bind)` never sees
  it: a sandbox can claim an unheld **UDP** port, disconnect, and receive datagrams for it on
  any local address (demonstrated end to end). Bounds, all measured — UDP only (`listen()` on
  such a socket = EINVAL); a port something already holds refuses it with `EADDRINUSE`; hence
  pre-binding declared ports in **both** socket types is what defends them. Residual: UDP on
  undeclared ports. `(deny network-outbound)` stops it outright. Never claim "a managed
  sandbox cannot bind anything" without this caveat.
  The precise rule is **"iff nothing holds `<addr>:<port>` SPECIFICALLY"** — with
  `SO_REUSEADDR` the claim coexists with a holder instead of failing, but macOS delivers to
  the most specific match, so the owner keeps its traffic. That is why `prebind` binds the
  sandbox's own address, never `0.0.0.0`. Also measured: the `<1024` privileged-port rule
  does NOT apply here (a non-root uid claimed 53/80/443), and no SBPL filter expresses "deny
  outbound naming a local port" — `(local ip "*:*")` matches but also kills plain `connect`.
- **A unix-socket bind CAN be filtered by path** — `(deny network-bind (local unix-socket
  (subpath "…")))` works, as do `path-literal` and `regex`, and they leave unix sockets
  elsewhere untouched. Useful to know, but note it does not isolate two sandboxes sharing a
  writable directory: they can pass bytes through a plain file just as well, so banning the
  socket only moves the channel.
- **Two things a blanket bind deny would break, and how they're handled.** It takes `AF_UNIX`
  with it (measured), so re-allow `(allow network-bind (local unix-socket))` — filesystem
  rules already bound where a unix socket can exist. And it blocks the port-0 bind that
  source-pinning used, so the interposer pins with **`connectx`** (`sae_srcaddr`) and
  **`IP_PKTINFO`** cmsg instead; both set the source *without* a bind (measured, at a
  receiver). `IP_PKTINFO`=26, `IPV6_PKTINFO`=46, `in_pktinfo`=12 B, `in6_pktinfo`=20 B.
  A datagram pinned this way leaves the socket UNBOUND, so `getsockname` shows `0.0.0.0` —
  never assert a pinned datagram source with it; measure at a receiver.
  Other measured filter limits: `*:0` is **rejected** outright, and port ranges don't parse;
  a profile stops compiling between 4096 and 8192 port filters (~230 ms at 4096), which is
  the other reason "deny every port individually" was never viable.
- **GPU/Metal works** under the sandbox with `allow_gpu` (mach-lookup to the Metal services) —
  validated with real MLX inference, including memory caps + mutual isolation of co-located jobs.
- **Test-fixture trap:** a memhog that writes-but-never-reads pages gets its stores dead-eliminated
  at `-O2` → nothing becomes resident → the memory cap never trips. Fixtures must read touched
  memory back into a printed checksum.
- **Hand-declared FFI structs must be the size the *kernel* writes, not the prefix you read.**
  `RusageInfoV4` must match `<sys/resource.h>`'s `rusage_info_v4` exactly (296 B) — it was
  truncated to 232 B, so `proc_pid_rusage` overflowed a stack buffer by 64 B on every sample.
  Debug frame padding hid it; **release segfaulted the supervisor**, silently killing resource
  caps, `exec`, and restarts. A `size_of` test now pins it — never "trim" such a struct.
- **`cargo test` runs DEBUG binaries** (`CARGO_BIN_EXE_*`), so optimization-dependent bugs pass
  every test and still ship. Release behavior needs the `release-smoke` CI job.

- Socket handover must preserve the caller's `O_NONBLOCK` and `FD_CLOEXEC` across `dup2`.
  Event loops may call `accept` until `EAGAIN`; losing nonblocking mode hangs the loop.
- UDP source pinning applies while the address is wildcard even after the kernel assigns
  an ephemeral port. Test two `sendto`/`sendmsg` calls on the same managed socket: checking
  only port zero pins the first datagram and loses identity on the second.
