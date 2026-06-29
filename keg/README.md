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
```

Run overrides (applied on top of the image's policy):
`-e KEY=VAL` env · `-v /host/dir` bind a host path writable (real access control:
unbound paths stay denied) · `--memory`/`--cpus` caps · `--network`/`--gpu` ·
`--detach`/`--name` · trailing args override the command. *(macOS has no mount or
network namespaces, so `-v` is a real host path and network is all-or-nothing.)*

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

| Instruction | Meaning |
|---|---|
| `TAG name:tag` | image tag (CLI `--tag` overrides) |
| `COPY <src> <dest>` | copy a host file/dir into the bundle |
| `RUN <shell cmd>` | build-time setup (cwd = bundle, `$BUNDLE` set) |
| `ENV KEY=VALUE` | runtime environment variable |
| `WORKDIR <dir>` | runtime working directory |
| `CMD <exec> <args…>` | the runtime command (or `CMD ["exec","a","b"]`) |
| `GPU` / `NETWORK` / `EXEC` | isolation toggles (`allow_gpu` / network / exec) |
| `HIDEPROCS` / `PRIVATETMP` / `STRICT` | isolation toggles |
| `WRITE <path>` / `DENYREAD <path>` | filesystem allow/deny |
| `LIMIT memory <bytes>` / `LIMIT cpu <pct>` | resource caps |
| `PREFETCH <asset-id>` | run-time asset (e.g. a model) fetched on first run, kept out of the image |

| `IGNORE <glob>` | exclude paths from the packaged image (e.g. `*.pyc`, `__pycache__`, build leftovers) |

`${BUNDLE}` (unpack dir) and `${MODEL_CACHE}` are preserved in `CMD`/`ENV`/`WRITE`
and expanded by `keg run` at run time, so images are location-independent.
The builder is **generic** — it packages a static binary, a shell script, or a
self-contained Python app equally well. See [`examples/`](examples/).

**What gets packaged:** the whole bundle directory becomes the image's single
layer — whatever `COPY` brings in plus whatever `RUN` produces (e.g. an `env/`) —
nothing outside the bundle (a pip cache in `~/.cache` is *not* included). Use
`IGNORE` (or `rm` in a `RUN`) to drop files you don't want shipped.

**Builds are sandboxed.** Each `RUN` step executes *under dsbx*: network and exec
are allowed (so `curl`/`pip`/etc. work), but writes are confined to the bundle,
`~/.cache`, `~/Library/Caches`, and temp — a build script can't touch your home,
project, or system. Pass `--no-sandbox-build` to run `RUN` steps directly instead.

## Self-contained images (zero-setup pull & run)

For "pull and run anywhere with no setup," a bundle can ship its **own runtime
environment** so it doesn't depend on anything installed on the host:

```
bundle/
  env/             # relocatable standalone interpreter + libraries
  policy.toml      # uses ${BUNDLE} / ${MODEL_CACHE} placeholders
  dsbx-image.json  # { "model": "...", ... } — large assets fetched at run time
  config.json      # portable OCI runtime config
```

`keg run` detects a self-contained bundle and:

1. **pre-fetches large assets** (e.g. model weights) into a persistent cache
   (`~/.cache/dsbx-models`) using the bundle's own runtime — only if missing, so
   later runs need no network;
2. **expands** `${BUNDLE}` (the unpack dir) and `${MODEL_CACHE}` in `policy.toml`
   so the image is location-independent;
3. runs the workload sandboxed with dsbx (e.g. network off, GPU on).

This keeps the image modest (the environment, not the multi-GB weights) while
the run stays isolated.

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
# Build a self-contained image (bundle ships a standalone python + mlx-lm):
keg build ./mlx-bundle -o ./mlx-image --tag mlx-qwen:14b
keg push  ./mlx-image docker.io/<you>/mlx-qwen:14b

# On any Apple-Silicon Mac — pull and run, no Python/venv setup:
keg run docker.io/<you>/mlx-qwen:14b
#   -> pre-fetches weights once, then runs the model on the GPU,
#      sandboxed (network off) by dsbx.
```
