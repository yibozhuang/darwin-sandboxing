#!/bin/sh
# SPDX-License-Identifier: MIT

# Build + deploy the in-cluster registry, and verify it serves the OCI v2 API.
# (up.sh already does this; this script lets you run example 00 on its own.)
EX_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$EX_DIR/lib.sh"

echo "==> compile the registry binary + build the image (so the agent needs no pull)"
compile_rs "$EX_DIR/00-registry/registry.rs" "$EX_DIR/00-registry/registry"
"$KEG" build -f "$EX_DIR/00-registry/Dsbxfile" -t keg-registry:1

echo "==> deploy it as a fleet App"
"$FLEET" apply -f "$EX_DIR/00-registry/registry.yaml"

echo "==> wait for it to serve http://$REGISTRY/v2/"
if wait_url "http://$REGISTRY/v2/" 40; then
    echo "OK — registry is up:"
    curl -s "http://$REGISTRY/v2/"; echo
    echo "push to it with:  keg push <image> $REGISTRY/<image>"
else
    echo "registry did not come up. Debug: fleet logs registry"; exit 1
fi
