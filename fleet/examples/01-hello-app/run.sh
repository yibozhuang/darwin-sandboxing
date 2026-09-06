#!/bin/sh
# SPDX-License-Identifier: MIT

# Build -> push -> deploy -> verify. Requires ../up.sh first.
EX_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$EX_DIR/lib.sh"
echo "==> build the hello image + push to the in-cluster registry"
build_and_push "$EX_DIR/01-hello-app" hello:1 >/dev/null
echo "==> deploy"
"$FLEET" apply -f "$EX_DIR/01-hello-app/01-hello-app.yaml"
echo "==> wait for 3/3 replicas"
wait_ready hello 3 && "$FLEET" get apps | grep -E "NAME|hello"
echo "==> logs (proof it built -> pushed -> pulled -> ran):"
sleep 3; "$FLEET" logs hello | head -6
