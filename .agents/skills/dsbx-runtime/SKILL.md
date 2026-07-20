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
  `dlsym(RTLD_NEXT)` → infinite loop); rewrite only `INADDR_ANY`. Works because macOS routes bind
  through libSystem; SIP only strips injection for `/usr/bin` system binaries, never user binaries.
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
