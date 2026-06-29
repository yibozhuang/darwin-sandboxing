# dsbx-oci

A small, **pure-Rust** OCI image toolchain + docker-like wrapper for
[dsbx](../README.md). Package a dsbx sandbox as an OCI image, move it through any
registry, and run it confined with dsbx — `build` / `push` / `pull` / `run`.

No shell-out: the registry protocol (OCI Distribution v2), image format, TLS
(`rustls`), gzip (`flate2`/miniz_oxide) and digests (`sha2`) are all implemented
in Rust. No `oras`, `skopeo`, or `docker`.

## Commands

```sh
dsbx-oci build <bundle> -o <layout> --tag name:tag   # bundle dir -> oci-layout
dsbx-oci push  <layout> <registry/repo:tag>          # oci-layout -> registry
dsbx-oci pull  <registry/repo:tag> -o <layout>       # registry  -> oci-layout
dsbx-oci run   <registry/repo:tag | local-layout>    # pull (if remote) -> unpack -> dsbx run
```

A **bundle** is a directory containing an OCI runtime `config.json` (so it's a
valid OCI bundle) and, for full dsbx isolation, a native `policy.toml`. `run`
prefers `policy.toml` (GPU/network/fs confinement that OCI can't express),
falling back to `config.json`.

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

`dsbx-oci run` detects a self-contained bundle and:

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
export DSBX_OCI_USER=<registry-username>
export DSBX_OCI_PASS=<registry-token>
dsbx-oci push <layout> docker.io/<you>/<repo>:tag
```

## Example: an MLX LLM as a portable sandbox

```sh
# Build a self-contained image (bundle ships a standalone python + mlx-lm):
dsbx-oci build ./mlx-bundle -o ./mlx-image --tag mlx-qwen:14b
dsbx-oci push  ./mlx-image docker.io/<you>/mlx-qwen:14b

# On any Apple-Silicon Mac — pull and run, no Python/venv setup:
dsbx-oci run docker.io/<you>/mlx-qwen:14b
#   -> pre-fetches weights once, then runs the model on the GPU,
#      sandboxed (network off) by dsbx.
```
