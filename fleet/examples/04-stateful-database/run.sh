#!/bin/sh
# SPDX-License-Identifier: MIT

EX_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$EX_DIR/lib.sh"
D="$EX_DIR/04-stateful-database"
build_and_push "$D" db:1 >/dev/null
"$FLEET" apply -f "$D/04-stateful-database.yaml"; wait_ready db 1
echo "==> first boot:"; sleep 3; "$FLEET" logs db | tail -3
echo "==> restart the replica (its volume must persist) ..."
"$KEG" rm -f db-0 >/dev/null 2>&1 || true
sleep 6
echo "==> after restart (boot #2, records accumulated -> volume persisted):"; "$FLEET" logs db | tail -3
