#!/bin/sh
# SPDX-License-Identifier: MIT

EX_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$EX_DIR/lib.sh"
D="$EX_DIR/08-namespaces"
build_and_push "$D" checkout:1 >/dev/null
"$FLEET" apply -f "$D/08-namespaces.yaml"
sleep 4
echo "==> apps in the default namespace (checkout NOT here):"; "$FLEET" get apps
echo "==> apps in team-payments:"; "$FLEET" -n team-payments get apps
