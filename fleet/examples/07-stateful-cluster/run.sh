#!/bin/sh
# SPDX-License-Identifier: MIT

EX_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$EX_DIR/lib.sh"
D="$EX_DIR/07-stateful-cluster"
build_and_push "$D" cluster-node:1 >/dev/null
"$FLEET" apply -f "$D/07-stateful-cluster.yaml"; wait_ready redis 3; sleep 3
echo "==> 3 cluster members running, each with its own volume:"
"$FLEET" get apps | grep -E "NAME|redis"
"$FLEET" logs redis | head -3
echo
echo "Peer-to-peer gossip on per-replica IPs + standard ports needs the overlay (root):"
echo "  sudo fleet server --agent --overlay ...   # each replica gets its own 100.64.x.y"
echo "  each binds 6379/16379 on its own IP -> reachable fleet-wide, no port collisions"
