<!-- SPDX-License-Identifier: MIT -->

# 00 · An image registry, running on fleet

Every other example follows the same loop: **build an image → push it to a registry →
deploy → the node agent pulls it → runs it.** This example provides that registry — and
it runs *as a fleet App*, so fleet hosts its own registry (dogfooding the whole stack).

## What's here

| File | What it is |
|---|---|
| [`registry.rs`](registry.rs) | A tiny, dependency-free OCI **Distribution v2** registry (std-only Rust, ~150 lines). Enough to `keg push`/`pull`. |
| [`Dsbxfile`](Dsbxfile) | Packages the built `registry` binary into the `keg-registry:1` image. |
| [`registry.yaml`](registry.yaml) | The fleet `App` that runs it. |
| [`run.sh`](run.sh) | Build → deploy → verify it serves. |

## The bootstrap (why this one is special)

You can't pull the registry image *from a registry* — nothing is serving yet. So the
`keg-registry:1` image is built into the **agent's local image store**, and the agent
runs it straight from there (`unpack_image` checks the local store before pulling). Once
it's up on `127.0.0.1:5001`, every other app goes through it.

## Run it

```sh
# from fleet/examples/
./up.sh                 # starts the cluster AND this registry (the easy path)

# ...or just this example, against an already-running cluster:
cd 00-registry && ./run.sh
```

Then push anything to it:

```sh
keg build -f some/Dsbxfile -t myapp:1   # -> myapp:1 in the local store
keg push myapp:1 127.0.0.1:5001/myapp:1 # -> the fleet-hosted registry
fleet apply -f myapp.yaml               # image: 127.0.0.1:5001/myapp:1 — the agent pulls it
```

## How it works

- **Runtime binding.** With no root there's no per-sandbox overlay IP, so the registry
  binds the shared host loopback — reachable at `127.0.0.1:5001` from the host (for `keg
  push`) and from the agent (for pulls). No sudo needed.
- **Storage.** Blobs + manifests persist under `$REGISTRY_ROOT` (defaults to the
  always-writable `${MODEL_CACHE}`; point it at a fleet volume for durable storage).
- **Port.** 5001, because `5000` is macOS's AirPlay Receiver.

> Not production-grade — no auth, no GC. It's a real, working registry for local dev and
> the examples; for production, push to ghcr.io / Docker Hub / a hardened registry.
