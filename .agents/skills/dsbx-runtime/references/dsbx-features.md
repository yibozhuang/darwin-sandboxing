<!-- SPDX-License-Identifier: MIT -->

# dsbx command + feature surface

The full command set (the main `SKILL.md` covers the model + macOS pitfalls). dsbx sandboxes a
bare process on stock macOS using only public APIs: a Seatbelt/SBPL profile (write / network /
exec confinement) + UID drop + chroot, with `setrlimit` hard caps and reactive soft caps for
memory & CPU%.

## Lifecycle & control

| Command | What it does |
|---|---|
| `run` | Run a process — foreground, or `--detach`. Source: `--policy` (TOML), `--bundle` (OCI dir), or `--oci` (config.json). |
| `create` / `start` | Split lifecycle — create a frozen "created" sandbox, then start it. |
| `state` | Status + pid (`--json` for machine-readable). |
| `list` | All sandboxes and their status. |
| `ps` | The sandbox's process tree (pids + exe paths). |
| `pause` / `resume` | Freeze / thaw the whole process tree. |
| `kill` | Signal by name or number (default `TERM`). |
| `delete` | Remove a sandbox (`--force`). |
| `exec` | Run a command inside a sandbox, joining its process group (control socket + `SCM_RIGHTS`). |
| `update` | Change a running sandbox's memory/CPU cap live (policy reload). |

## Observability

| Command | What it does |
|---|---|
| `events` | Stream tree-wide resource usage as JSON. |
| `logs` | Captured stdout/stderr. |
| `stats` | Live tree-wide CPU / memory. |
| `profile` | Dump the generated SBPL profile (for debugging the sandbox). |
| `spec` | Emit a dsbx TOML policy. |
| `features` | Print the macOS capability matrix. |

## Isolation & resources

- **Isolation** — Seatbelt/SBPL (write / network / exec confinement) + UID drop + chroot. macOS
  has no namespaces, so this is *enforcement* isolation on a shared kernel (container-grade, not
  VM-grade). Reads stay open (deny-by-default reads abort a dynamically-linked binary before
  `main()`); read confinement is done by denying each top-level entry outside the allowed set. GPU/Metal via `allow_gpu`.
- **Resources** — `setrlimit` (CPU-seconds, FDs, stack) is a hard cap; memory (`phys_footprint`)
  and CPU% have no public hard cap (no cgroups) → reactive poll-and-signal soft caps.
- **Detachment** — dsbx double-forks + `setsid` so a sandbox reparents to launchd and outlives
  its launcher.

## Policy format

Native **TOML** policy is primary (`dsbx spec` emits one; keg generates them from Dsbxfiles).
dsbx also does a **best-effort OCI bundle import** (`--bundle` / `--oci`): it maps the portable
subset (`process.args`/`env`/`cwd`, `rlimits`, `memory`/`cpu`, `root.path`) onto the native
policy and ignores fields with no macOS analog (namespaces, cgroups, devices, seccomp) with
warnings. Its real capabilities (SBPL, `deny_read`, soft caps) live in the TOML, not in
`config.json`.

## Not available on macOS

- Live **checkpoint / restore** of a running process tree needs CRIU, a Linux-kernel feature —
  there is no macOS equivalent, so it is not implemented.
