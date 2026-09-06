<!-- SPDX-License-Identifier: MIT -->

# keg

The **CLI** for building, shipping, and running sandboxed images on macOS, built
on the [dsbx](../dsbx/README.md) runtime.
Manage **images** and **containers**, all **pure Rust** — the OCI Distribution v2
protocol, image format, TLS (`rustls`), gzip (`flate2`/miniz_oxide) and digests
(`sha2`) are implemented here — no external tooling, no shell-out.

`keg` is also a **library** (`keg::{store, image, registry, runtime, instance}`)
so a multi-sandbox manager (`keg compose`) or a server can be built on top.

Build from the repo root (`make release`, or `cargo build --release -p keg`); the
binary lands at `target/release/keg` (alongside `dsbx`, which keg runs).

## Images

```sh
keg init                     # scaffold a starter Dsbxfile
keg build -f Dsbxfile -t name:tag     # build into the local store (also: build <bundle>);
                             # untagged builds get a generated unique tag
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

## Registries

```sh
keg config                                              # show current defaults
keg config --default-registry ghcr.io/me                # short targets: keg push myimg:1
keg config --insecure-registry registry.internal:5000   # plain HTTP, no TLS
```

Push/pull is HTTPS-only by default. Loopback is always allowed over plain HTTP;
any other plain-HTTP registry must be marked `insecure` first. The setting lives
in `~/.keg/config.toml` and applies to every pull and push.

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
```

**Host data is denied by default.** A container may touch only what `keg` grants it:
its own bundle, the asset cache, and the paths you share with `-v`. Everything else —
your `$HOME`, `/opt`, `/Library`, `/Applications`, `/Volumes`, the shared temp dirs,
and **other containers** — is unreadable *and undiscoverable* (content and existence);
only the minimal system paths a dynamically linked binary needs stay readable. The
grant is passed on the command line, and an image's own `policy.toml` can only ever
**narrow** it — never widen it.

Run overrides (applied on top of the image's policy):
`-e KEY=VAL` env · `-v /path[:ro]` share a host path (rw or read-only) ·
`-p 443` allow only
those outbound ports (else `--network` for all) · `--memory`/`--cpus` caps ·
`--gpu` · `--detach`/`--name` · trailing args override the command. *(macOS has no
mount namespace, so `-v` shares the real host path; ports are filtered by Seatbelt,
but there is no inbound port publishing like `-p host:container`.)*

Containers are records under `~/.keg/containers/` (root: `/var/db/dsbx/containers/`) with a persistent bundle;
lifecycle ops delegate to dsbx by id.

## Multi-sandbox projects (`keg compose`)

Declare several sandboxes in one `keg-compose.yml` (YAML) and run them together:

```sh
keg compose up          # build (if needed) + start all, in dependency order
keg compose up web      # ...or just web (and its dependencies)
keg compose ps          # status of each service
keg compose logs api    # one service's output
keg compose exec api sh # run a command inside a service
keg compose restart api / keg compose stop api
keg compose down        # stop + remove them all
```

```yaml
name: demo                      # project name (default: the file's directory)
services:
  api:
    build: ./api/Dsbxfile       # build this Dsbxfile, then run it
    network: true
    expose: 8080                # dependents get API_ADDR=127.0.0.1:8080 injected
    env: ["MODE=${MODE:-prod}"] # ${VAR}/.env interpolation; also: env_file: [...]
  worker:
    image: myworker:1           # ...or run an already-built image
    depends_on: [api]           # started after api; reads $API_ADDR to reach it
    restart: on-failure         # no | on-failure[:N] | always | unless-stopped
    profiles: [batch]           # only with: keg compose --profile batch up
    memory: 536870912           # plus volumes/cpus/gpu/ports/strict/command
```

Subcommands: `up [svc…]` · `down [--remove-orphans]` · `build` · `config` · `ps` ·
`logs [svc…]` · `exec <svc> <cmd>` · `run <svc> [cmd]` (one-off, foreground) ·
`restart`/`start`/`stop`/`kill`/`rm [svc…]`.
Each service becomes a managed container named `<project>-<service>`; it sets
`build` (a Dsbxfile path) and/or `image` (a stored/pulled tag), plus the same
deploy-time controls as `keg run`. With `build`, the image is tagged
`<project>-<service>:latest` — or `image`'s value when both are set (so a
compose build can produce a versioned, pushable name). `depends_on` orders startup; `restart` re-spawns
on exit (the dsbx supervisor); `profiles` gate opt-in services.

**Service discovery.** Sandboxes **share the host loopback**, so a service that
`expose`s a port is reachable at `127.0.0.1:<port>` by any peer. When `worker`
depends on `api`, keg injects `API_HOST` / `API_PORT` / `API_ADDR` into `worker` —
read those instead of hard-coding the address.

**Isolated networks (root).** Declare `networks:` and attach services to group
them — a service can only reach peers that **share a network**:

```yaml
networks:
  frontend: {}
  backend:  {}
services:
  web:    { image: web:1,    networks: [frontend] }
  api:    { image: api:1,    networks: [frontend, backend] }  # bridges both
  db:     { image: db:1,     networks: [backend] }            # web cannot reach it
```

Each network is a private loopback `/24`; each service gets an IP on every network
it joins and runs under a dedicated uid. A **`pf` firewall** then blocks each
service's uid from all other keg networks — so `web`↔`api` and `api`↔`db` work but
`web`↔`db` is denied (verified). Discovery (`<PEER>_HOST/_ADDR`) is **scoped to
shared networks**, and `KEG_IP`/`KEG_IP_<NET>` tell a service its own IPs to bind.
This needs **`sudo keg compose up`** (pf + interfaces + accounts are root-only);
`down` tears it all down. macOS has no network namespace, so this is *enforcement*
isolation (a sandbox can't *reach* another network, but shares the host stack) —
not bridge networks or DNS. Omit `networks:` for the flat default (no root needed).

See [`examples/keg-compose.yml`](examples/keg-compose.yml).

## Building images: the `Dsbxfile`

Describe any workload with a simple **`Dsbxfile`** and
`keg build -f Dsbxfile`. (macOS has no container rootfs, so these instructions
assemble a bundle dir + a dsbx isolation policy rather than a rootfs.) A Dsbxfile
declares the workload's **identity** and the **capabilities** it needs; deployment
choices (resource caps, host-path sharing, lockdown) are **`keg run` flags**, and
private-tmp + process-hiding are **secure defaults** applied by keg.

The image *name* is not an instruction: a tag names the image in the store/registry,
so it comes from `keg build -t` (untagged builds get a generated unique tag).

| Instruction | Meaning |
|---|---|
| `FROM <image>` | build on a base image — inherit its files **and** its config (see below) |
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
(glob patterns, one per line). `${BUNDLE}` (unpack dir) and `${MODEL_CACHE}` (a persistent
keg-managed cache, always writable) are expanded by `keg run`, so images are
location-independent. The builder is **generic** — a static binary, a shell
script, or a self-contained Python app. See [`examples/`](examples/).

Everything else is a **runtime control** on `keg run`: `--memory`/`--cpus` (caps),
`-v PATH[:ro]` (host-path sharing), `--strict` (lockdown),
`--show-procs` (undo the default process-hiding), `--gpu`/`--network`/`-p`
(force-on a capability).

**What gets packaged:** the whole bundle directory becomes the image's top layer
(over any `FROM` base layers) — whatever `COPY` brings in plus whatever `RUN`
produces (e.g. an `env/`) — nothing outside the bundle (a pip cache in `~/.cache` is
*not* included). Use a `.dsbxignore` file (or `rm` in a `RUN`) to drop files you
don't want shipped.

**Builds are sandboxed.** Each `RUN` step executes *under dsbx*: network and exec
are allowed (so `curl`/`pip`/etc. work), but writes are confined to the bundle,
`~/.cache`, `~/Library/Caches`, and temp — a build script can't touch your home,
project, or system. Pass `--no-sandbox-build` to run `RUN` steps directly instead.

## Building on a base image (`FROM`)

`FROM <image>` builds on top of another image (a stored tag, or an oci-layout dir):
the child reuses the base's **layers** (files) *and* **inherits its runtime config**,
declaring only what differs. Inheritance rules:

- **CMD** / **WORKDIR** — inherited unless the child sets its own (child overrides).
- **ENV** — the base's variables, then the child's; a child `ENV` with the same key
  replaces the base's, others are kept.
- **Capabilities** (`NETWORK`/`PORT`/`GPU`/`EXEC`) — the **union** (a child can widen,
  never narrow, the base).

So a shared binary + its command live in one base image, and each variant is tiny:

```dockerfile
# base.Dsbxfile — build once: keg build -f base.Dsbxfile -t httpbase:1
COPY ./httpapp app/httpapp
CMD ["${BUNDLE}/app/httpapp"]
NETWORK

# web.Dsbxfile — a variant: no re-COPY, no re-CMD
# keg build -f web.Dsbxfile -t web:1
FROM httpbase:1
ENV MESSAGE=hello from web
```

The base layer travels with each child on `push`, so a pulled child is self-contained
(the base image itself need not be pushed) — build a shared binary + its command into one
base image, and keep every variant on top of it down to a couple of lines.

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

For private repos and `push`, set credentials in the environment — never baked
into an image:

```sh
export KEG_USER=<registry-username>
export KEG_PASS=<registry-token>
keg push <layout> ghcr.io/<you>/<repo>:tag
```

Or persist them with `keg login --user <u>` (token on stdin) -> `~/.keg/auth.json`
(0600). `$KEG_USER`/`$KEG_PASS` win when both are present.

## Example: an MLX LLM as a portable sandbox

```sh
# Build a self-contained image (a Dsbxfile that builds standalone python + mlx-lm):
keg build -f examples/Dsbxfile.qwen
keg push  mlx-qwen:14b ghcr.io/<you>/mlx-qwen:14b

# On any Apple-Silicon Mac — no Python/venv setup:
keg run --network ghcr.io/<you>/mlx-qwen:14b   # first run fetches weights
keg run ghcr.io/<you>/mlx-qwen:14b             # then runs on the GPU, offline
```
