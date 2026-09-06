#!/bin/sh
# SPDX-License-Identifier: MIT

# Tear down the local cluster started by up.sh, and stop any sandboxes it ran.
EX_DIR=$(cd "$(dirname "$0")" && pwd)
. "$EX_DIR/lib.sh"

DATA=${FLEET_DATA:-$HOME/.fleet/dev}
if [ -f "$DATA/server.pid" ]; then
    kill "$(cat "$DATA/server.pid")" 2>/dev/null || true
    rm -f "$DATA/server.pid"
fi
pkill -f "fleet server" 2>/dev/null || true   # SIGTERM: graceful networking teardown
sleep 2
pkill -9 -f "fleet server" 2>/dev/null || true # SIGKILL fallback (should be unneeded — SIGTERM is graceful)

# Stop + remove the dsbx sandboxes the agent created (they double-fork to survive the
# agent, so killing the server alone leaves them running).
DSBX=$(find_bin dsbx)
"$DSBX" list 2>/dev/null | awk 'NR>1{print $1}' | while read -r c; do
    "$DSBX" delete "$c" --force >/dev/null 2>&1 || true
done
"$KEG" ps -a 2>/dev/null | awk 'NR>1{print $1}' | while read -r c; do
    "$KEG" rm -f "$c" >/dev/null 2>&1 || true
done

echo "cluster stopped."
