#!/bin/sh
# SPDX-License-Identifier: MIT

# Shared helpers for the fleet examples. Sourced by each example's run.sh and by
# up.sh / down.sh. Locates the built binaries and defines the local registry address.
set -e

# EX_DIR = fleet/examples. Callers set it before sourcing (a subfolder run.sh points it
# one level up); default to $0's dir for scripts that live directly in examples/.
: "${EX_DIR:=$(cd "$(dirname "$0")" && pwd)}"
ROOT=$(cd "$EX_DIR/../.." && pwd)   # repo root = two levels up from fleet/examples/

# Prefer release binaries, then debug, then $PATH.
find_bin() {
    for p in "$ROOT/target/release/$1" "$ROOT/target/debug/$1"; do
        [ -x "$p" ] && { echo "$p"; return; }
    done
    command -v "$1" || { echo "error: '$1' not found — run 'make release' (or 'cargo build')" >&2; exit 1; }
}
KEG=$(find_bin keg)
FLEET=$(find_bin fleet)

# The local cluster runs on fleet's default address, so `fleet` needs no --server.
SERVER=${FLEET_SERVER:-http://127.0.0.1:7070}
export FLEET_SERVER=$SERVER

# The in-cluster registry (example 00) serves here (5000 is macOS AirPlay — avoid it).
REGISTRY=127.0.0.1:5001

# compile_rs <src.rs> <out-binary> — build a std-only example app with rustc.
compile_rs() {
    command -v rustc >/dev/null || { echo "error: rustc not found (install via rustup)" >&2; exit 1; }
    rustc -O "$1" -o "$2"
}

# ensure_httpbase — build the shared base image `httpbase:1` (the compiled httpapp
#   binary + its CMD/NETWORK) into the local store, once. The HTTP-app examples
#   (02, 03, 06) then `FROM httpbase:1` instead of each re-compiling + COPYing the
#   binary. Idempotent + build-cached; the base layer travels with each child on push.
ensure_httpbase() {
    compile_rs "$EX_DIR/_shared/httpapp.rs" "$EX_DIR/_shared/httpapp"
    "$KEG" build -f "$EX_DIR/_shared/Dsbxfile" -t httpbase:1 >&2
}

# build_and_push <example-dir> <name:tag>
#   Build the Dsbxfile in <example-dir> into the local store, then push to the
#   in-cluster registry as $REGISTRY/<name:tag>. Prints the full image ref to use.
build_and_push() {
    dir=$1; tag=$2
    "$KEG" build -f "$dir/Dsbxfile" -t "$tag" >&2
    "$KEG" push "$tag" "$REGISTRY/$tag" >&2
    echo "$REGISTRY/$tag"
}

# wait_url <url> <seconds> — poll until an HTTP GET succeeds.
wait_url() {
    i=0
    while [ "$i" -lt "${2:-30}" ]; do
        curl -s --max-time 2 "$1" >/dev/null 2>&1 && return 0
        i=$((i + 1)); sleep 1
    done
    return 1
}

# wait_ready <app> <n> <seconds> — wait until `fleet get apps` shows n/n ready.
wait_ready() {
    i=0
    while [ "$i" -lt "${3:-60}" ]; do
        "$FLEET" get apps 2>/dev/null | grep -qE "^$1 +$2/$2 " && return 0
        i=$((i + 1)); sleep 1
    done
    return 1
}
