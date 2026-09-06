#!/bin/sh
# SPDX-License-Identifier: MIT

# Bring up a single-machine fleet cluster + the in-cluster registry (example 00).
# Run this once, then run any example's ./run.sh. Tear down with ./down.sh.
#
# No sudo needed: without root there's no per-sandbox overlay networking, so apps bind
# the shared host loopback and are reachable at 127.0.0.1. (The networking examples note
# where sudo unlocks the real per-sandbox IPs / policy.)
EX_DIR=$(cd "$(dirname "$0")" && pwd)
. "$EX_DIR/lib.sh"

if curl -s --max-time 2 "$SERVER/healthz" >/dev/null 2>&1; then
    echo "cluster already up at $SERVER"
else
    echo "starting control plane + agent ($SERVER) ..."
    DATA=${FLEET_DATA:-$HOME/.fleet/dev}; mkdir -p "$DATA"
    # single binary: control plane + an in-process node agent, on the default address.
    # Durable (--data-dir): Apps + cluster state survive a restart; on restart the agent
    # re-registers this node and reconciles the sandboxes back.
    nohup "$FLEET" server --listen 127.0.0.1:7070 --agent --data-dir "$DATA" \
        >"$DATA/server.log" 2>&1 &
    echo $! >"$DATA/server.pid"
    wait_url "$SERVER/healthz" 20 || { echo "control plane did not start; see $DATA/server.log"; exit 1; }
    echo "cluster up."
fi

# Build the registry image into the local store (so the agent runs it WITHOUT needing a
# registry — solving the bootstrap), then deploy it as a fleet App.
echo "building + deploying the in-cluster registry ..."
compile_rs "$EX_DIR/00-registry/registry.rs" "$EX_DIR/00-registry/registry"
"$KEG" build -f "$EX_DIR/00-registry/Dsbxfile" -t keg-registry:1 >/dev/null
"$FLEET" apply -f "$EX_DIR/00-registry/registry.yaml" >/dev/null
if wait_url "http://$REGISTRY/v2/" 40; then
    echo "registry up at http://$REGISTRY  (push here: keg push <img> $REGISTRY/<img>)"
else
    echo "registry did not come up; check: fleet logs registry"; exit 1
fi

echo
echo "ready. Try an example:  (cd 01-hello-app && ./run.sh)"
echo "tear down:               ./down.sh"
