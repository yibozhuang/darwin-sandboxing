#!/bin/sh
# SPDX-License-Identifier: MIT

EX_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$EX_DIR/lib.sh"
D="$EX_DIR/05-scheduling"
build_and_push "$D" worker:1 >/dev/null
"$FLEET" apply -f "$D/05-scheduling.yaml"
sleep 5
echo "==> batch runs (3/3); inference + latency-sensitive stay pending (constraints unmet):"
"$FLEET" get apps | grep -E "NAME|batch|inference|latency-sensitive"
