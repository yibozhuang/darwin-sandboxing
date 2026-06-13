# dsbx — per-process sandbox + resource supervisor for stock macOS

A "cgroups + namespaces, lite" for macOS that uses **only documented/shipping
public interfaces** — no XNU changes, no kext, no VM, no Apple-only entitlements.
You give it a TOML policy; it isolates a process and controls its resources.

## What it composes

| Concern | Mechanism | Nature |
|---|---|---|
| Filesystem / network / exec isolation | Seatbelt `sandbox_init` (inline SBPL) | kernel-enforced |
| UID isolation, chroot | `setgid`/`setuid`/`chroot` (needs root) | kernel-enforced |
| CPU-seconds, FD count, stack | `setrlimit` | kernel-enforced |
| Background QoS (CPU + I/O throttle) | `setpriority(PRIO_DARWIN_BG)` | kernel-enforced |
| Memory ceiling | poll `proc_pid_rusage` → SIGTERM/SIGKILL | **soft** (reactive) |
| CPU-percent ceiling | duty-cycle SIGSTOP/SIGCONT (`cpulimit` trick) | **soft** (reactive) |

The two "soft" rows are soft *because stock macOS has no public hard cap for
them* — the real ones live in the private jetsam/ledger SPI. See "Honest limits".

## Usage

```sh
cargo build
sudo ./target/debug/dsbx run -p examples/restricted.toml   # sudo only if uid/gid/chroot set
./target/debug/dsbx profile -p examples/restricted.toml    # dump generated SBPL, no exec
```

Policy schema: see `src/policy.rs` and `examples/restricted.toml`.

## Design notes / gotchas

- **Deny-by-default sandbox.** Reads are wide-open unless you set `allow_read`
  (needed so dynamically linked binaries can start); writes/network/exec are
  denied unless allowed.
- **`mach-lookup` is allowed broadly** — many libSystem services need it. This is
  the weakest isolation point; tighten with an explicit service allowlist later.
- **Path canonicalization.** allow-list paths are resolved through symlinks
  because Seatbelt matches real paths (`/tmp` → `/private/tmp`).
- **`exec` confinement is brittle.** `/bin/sh` re-execs itself as `/bin/bash`
  (a "variant"), which a literal-exec allowlist blocks. Use `allow_exec = true`
  or list the real binaries when the target spawns children.
- **Fork-safety.** All allocations/CStrings/SBPL are built before `fork`; the
  supervisor is single-threaded until after spawn.

## Honest limits (the stock-macOS ceiling)

- Memory/CPU% caps are **reactive**, not hard ceilings. A process can briefly
  exceed before the monitor reacts. Real hard caps need `memorystatus_control` /
  coalition SPI (private, root + Apple entitlement) — out of scope here.
- No true PID/mount/network *namespaces* — macOS has no public primitive. We
  approximate isolation via the sandbox view + UID + chroot.
- `ps %CPU` is a lagging lifetime average; instantaneous throttled usage tracks
  the target more closely than a single `ps` sample suggests.

## Layout

- `src/policy.rs` — TOML policy schema
- `src/sandbox.rs` — SBPL generation + `sandbox_init` wrapper
- `src/spawn.rs` — fork → rlimits → chroot → sandbox → privilege drop → exec
- `src/monitor.rs` — soft memory/CPU enforcement + waitpid
- `src/sys.rs` — FFI for interfaces not in the `libc` crate
