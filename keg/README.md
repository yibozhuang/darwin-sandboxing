# keg

The **docker-like CLI** for sandboxed images on macOS, built on the
[dsbx](../README.md) runtime (dsbx is the runc/containerd; keg is the docker).
Manage **images** and **containers**, all **pure Rust** — the OCI Distribution v2
protocol, image format, TLS (`rustls`), gzip (`flate2`/miniz_oxide) and digests
(`sha2`) are implemented here. No `oras`/`skopeo`/`docker`, no shell-out.

`keg` is also a **library** (`keg::{store, image, registry, runtime, instance}`)
so a compose-style multi-sandbox manager or a server can be built on top.

## Images

```sh
keg init                     # scaffold a starter Dsbxfile
keg build -f Dsbxfile [-t name:tag]   # build into the local store (also: build <bundle>)
keg images                   # list stored images (alias: list)
keg inspect <tag>            # show command / env / isolation / metadata
keg tag <src> <new>          # add another tag
keg pull <ref> / keg push <tag> <ref>   # registry <-> store
keg login --user <u>         # store creds in ~/.keg/auth.json (token on stdin)
keg save <tag> -o img.tgz / keg load img.tgz   # offline tarball transfer
keg rmi <tag>  /  keg prune  # remove an image / GC unreferenced blobs
keg unpack <layout> -o <dir> # oci-layout -> bundle dir
```

Images live in a local **store** (`oci-layout` under `$KEG_ROOT`, default
`~/.keg/store`), referenced by tag. Large blobs stream to the registry in chunks,
so fat (weights-baked) multi-GB images push without exhausting memory.

## Containers (running instances)

```sh
keg run [opts] <image> [cmd...]   # foreground; or -d --name <n> for a managed container
keg ps                            # list containers + status/pid
keg logs <name> [-e]              # captured stdout/stderr
keg exec <name> <cmd...>          # run a command inside, same confinement
keg stats <name>                  # live tree-wide CPU/memory
keg stop/kill/restart/rm <name>   # lifecycle
keg top <name> / keg events <name>     # processes / live events
keg cp <src> <name>:<dst>              # copy files in/out of a container
keg ps -a                              # include stopped containers
keg version / keg df                   # versions / store disk usage
keg config --registry ghcr.io/me       # default registry; then: keg push myimg:1
```

Run overrides (applied on top of the image's policy):
`-e KEY=VAL` env · `-v /path[:ro]` share a host path (rw or read-only) ·
`--isolated` deny all your host data except the shares · `-p 443` allow only
those outbound ports (else `--network` for all) · `--memory`/`--cpus` caps ·
`--gpu` · `--detach`/`--name` · trailing args override the command. *(macOS has no
mount namespace, so `-v` shares the real host path; ports are filtered by Seatbelt,
but there is no inbound port publishing like `-p host:container`.)*

Containers are records under `~/.keg/containers/` with a persistent bundle;
lifecycle ops delegate to dsbx by id.

A **bundle** is a directory containing an OCI runtime `config.json` (so it's a
valid OCI bundle) and, for full dsbx isolation, a native `policy.toml`. `run`
prefers `policy.toml` (GPU/network/fs confinement that OCI can't express),
falling back to `config.json`. Large blobs are streamed to the registry in
chunks, so fat (weights-baked) multi-GB images push without exhausting memory.

## Building images: the `Dsbxfile`

Rather than hand-assemble a bundle, describe any workload with a **Dockerfile-
flavored `Dsbxfile`** and `keg build -f Dsbxfile -o ./image`. (macOS has no
container rootfs, so instead of a base image these instructions assemble a bundle
dir + a dsbx isolation policy.)

A Dsbxfile declares the workload's **identity** and the **capabilities** it
needs. Deployment choices (resource caps, host-path sharing, lockdown level) are
**`keg run` flags**, never baked into the image; private-tmp + process-hiding are
**secure defaults** applied by keg.

| Instruction | Meaning |
|---|---|
| `TAG name:tag` | image tag (CLI `--tag` overrides) |
| `FROM <image>` | reuse a base image's layers (shared env stored/pushed once) |
| `COPY <src> <dest>` | copy a host file/dir into the bundle |
| `RUN <shell cmd>` | build-time setup (jailed under dsbx; cwd = bundle, `$BUNDLE` set) |
| `ENV KEY=VALUE` | runtime environment variable |
| `WORKDIR <dir>` | runtime working directory |
| `CMD <exec> <args…>` | the runtime command (or `CMD ["exec","a","b"]`) |
| `ARG NAME=default` | build-time variable, substituted as `${NAME}`, overridden by `--build-arg` |
| `LABEL key=value` | image metadata (shown by `keg inspect`) |
| `GPU` | the workload needs Metal/GPU |
| `NETWORK` / `PORT <n>` | the workload needs outbound network (all, or only port `<n>`) |
| `EXEC` | the workload spawns other binaries (e.g. a shell) |

Exclude paths from the image with a **`.dsbxignore`** file next to the Dsbxfile
(like `.dockerignore`). `${BUNDLE}` (unpack dir) and `${MODEL_CACHE}` (a persistent
keg-managed cache, always writable) are expanded by `keg run`, so images are
location-independent. The builder is **generic** — a static binary, a shell
script, or a self-contained Python app. See [`examples/`](examples/).

Everything else is a **runtime control** on `keg run`: `--memory`/`--cpus` (caps),
`-v PATH[:ro]` / `--isolated` (host-path sharing), `--strict` (lockdown),
`--show-procs` (undo the default process-hiding), `--gpu`/`--network`/`-p`
(force-on a capability).

**What gets packaged:** the whole bundle directory becomes the image's single
layer — whatever `COPY` brings in plus whatever `RUN` produces (e.g. an `env/`) —
nothing outside the bundle (a pip cache in `~/.cache` is *not* included). Use a
`.dsbxignore` file (or `rm` in a `RUN`) to drop files you don't want shipped.

**Builds are sandboxed.** Each `RUN` step executes *under dsbx*: network and exec
are allowed (so `curl`/`pip`/etc. work), but writes are confined to the bundle,
`~/.cache`, `~/Library/Caches`, and temp — a build script can't touch your home,
project, or system. Pass `--no-sandbox-build` to run `RUN` steps directly instead.

## Self-contained images (zero-setup pull & run)

For "pull and run anywhere with no setup," a Dsbxfile can `RUN` steps that build
the workload's **own runtime environment** into `env/`, so the image depends on
nothing installed on the host (see `examples/Dsbxfile.qwen`).

Large assets like model weights stay **out of the image** — the launcher fetches
them on first run into `${MODEL_CACHE}` (a persistent, always-writable cache keg
maps in). So the typical model flow is:

```sh
keg run --network mlx-qwen:14b   # first run: downloads weights to ${MODEL_CACHE}
keg run mlx-qwen:14b             # later runs: offline (network off by default)
```

`keg run` expands `${BUNDLE}` (the unpack dir) and `${MODEL_CACHE}` so the image
is location-independent, and runs the workload sandboxed with dsbx. This keeps the
image modest (the environment, not the multi-GB weights) while the run stays
isolated.

## Credentials

For private repos and `push`, set credentials in the environment — they are never
read from or written to disk by the tool, and never baked into an image:

```sh
export KEG_USER=<registry-username>
export KEG_PASS=<registry-token>
keg push <layout> docker.io/<you>/<repo>:tag
```

## Example: an MLX LLM as a portable sandbox

```sh
# Build a self-contained image (a Dsbxfile that builds standalone python + mlx-lm):
keg build -f examples/Dsbxfile.qwen
keg push  mlx-qwen:14b docker.io/<you>/mlx-qwen:14b

# On any Apple-Silicon Mac — no Python/venv setup:
keg run --network docker.io/<you>/mlx-qwen:14b   # first run fetches weights
keg run docker.io/<you>/mlx-qwen:14b             # then runs on the GPU, offline
```
