---
name: keg-images
description: Build, ship, and run sandboxed images with keg. Use when authoring a Dsbxfile, building/pushing/pulling images, running or debugging containers, standing up a local registry, or making self-contained (zero-setup) images. Covers the Dsbxfile instruction set, ${BUNDLE}/${MODEL_CACHE} expansion, credentials via env, and gotchas.
compatibility: macOS. keg runs the dsbx binary; sandboxed builds/runs work without root.
---

<!-- SPDX-License-Identifier: MIT -->

# Build & run images with keg

keg is a docker-like tool on dsbx: pure-Rust OCI Distribution v2 (build/push/pull), an image
store (`~/.keg/store`), and containers. No shell-out, no external tooling.

## The Dsbxfile

Describes a workload's **identity + capabilities** (deploy-time controls like caps/mounts are
`keg run` flags, not build instructions). macOS has no rootfs, so a build assembles a **bundle
dir + a dsbx policy**, not a rootfs.

The image *name* is **not** an instruction — a tag names the image in the store/registry, so
it comes from `keg build -t name:tag` (untagged builds get a generated unique tag; `keg compose`
tags built services `<project>-<service>:latest`, or the service's `image:` when set).

| Instruction | Meaning |
|---|---|
| `FROM <image>` | build on a base image: inherit its files + CMD/ENV/WORKDIR/caps (child overrides CMD/WORKDIR, overrides ENV per-key, unions caps) |
| `COPY <src> <dest>` | copy a host path into the bundle |
| `RUN <cmd>` | build-time step, **sandboxed** (net+exec allowed, writes confined to the bundle/caches) |
| `ENV KEY=VALUE` | runtime env (**no inline `# comment` — the value swallows it**) |
| `WORKDIR` / `CMD ["exec","a"]` | runtime cwd / command |
| `ARG NAME=default` | build var, `${NAME}`, overridden by `--build-arg` |
| `NETWORK` / `PORT <n>` | needs outbound network (all / only port n) |
| `EXEC` / `GPU` | spawns other binaries / needs Metal |

`keg run` expands **`${BUNDLE}`** (unpack dir) and **`${MODEL_CACHE}`** (a persistent, always-writable
cache) in the policy/env, so images are location-independent. Exclude files with a `.dsbxignore`.

## Common flow

```sh
keg build -f Dsbxfile -t name:tag            # -> local store  (also --build-arg K=V)
keg run [opts] <tag> [cmd...]                # foreground; -d --name for a managed container
keg ps / logs <n> / exec <n> <cmd> / stop|rm # container lifecycle
keg push <tag> <registry>/<repo>:tag         # creds: $KEG_USER/$KEG_PASS, else `keg login`
keg pull <ref>                               # into the store
```

Run overrides: `-e K=V`, `-v /path[:ro]`, `-p <port>`/`--network`, `--memory/--cpus`, `--gpu`.
Host data is denied by default: a container sees only its bundle, the asset cache, and `-v` shares.

## Local registry & self-contained images

- A **local registry** to push/pull without external services: `fleet/examples/00-registry` runs one
  *as a fleet App* (pure-Rust OCI v2, `127.0.0.1:5001`). Handy for any e2e loop.
- Registries are **HTTPS-only except loopback**. For a plain-HTTP registry on any other host:
  `keg config --insecure-registry <host>[:port]` — stored in `~/.keg/config.toml`, honored by
  every push and pull (including the runtime's, so a sandbox can run such an image).
- **Self-contained image:** `RUN` steps that build the workload's own runtime into `env/` so it
  needs nothing on the host; large assets (weights) stay out of the image and are fetched into
  `${MODEL_CACHE}` on first run. See `keg/examples/Dsbxfile.qwen`.

## Gotchas

- Port **5000 is macOS AirPlay** — pick another.
- A **mutable tag** is cached: if you rebuild the same `name:tag`, consumers that already pulled
  it keep the old copy until you `keg rmi <ref>` (or use a new tag).

## Container storage

Root records and bundles live at `/var/db/dsbx/containers`; unprivileged containers live beside
the image store in `containers`. Use only the current location and record format. Do not add
automatic migrations or fallback reads of older records.
Restart and removal still require the runtime to confirm the sandbox has stopped before
changing its bundle. The image store remains separate from unpacked bundles.
