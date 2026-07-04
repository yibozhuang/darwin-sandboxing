#!/bin/sh
EX_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$EX_DIR/lib.sh"
D="$EX_DIR/09-custom-resource"
echo "==> define the custom kind + create one object"
"$FLEET" apply -f "$D/09-custom-resource.yaml"
sleep 2
echo "==> the new kind is registered + routable:"
"$FLEET" get kinds 2>/dev/null | grep -iE "kind|cronjob" | head
echo "==> use it exactly like a built-in kind:"
"$FLEET" get cronjobs
echo "==> ...and a client can consume it over the generic REST API:"
FLEET_SERVER="$SERVER" "$D/consume.sh"
