#!/bin/sh
# SPDX-License-Identifier: MIT

EX_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$EX_DIR/lib.sh"
D="$EX_DIR/03-health-and-rollout"
ensure_httpbase
echo "==> build two versions (api:1 = v1, api:2 = v2) + push"
"$KEG" build -f "$D/Dsbxfile" --build-arg VERSION=v1 -t api:1 >/dev/null
"$KEG" build -f "$D/Dsbxfile" --build-arg VERSION=v2 -t api:2 >/dev/null
"$KEG" push api:1 "$REGISTRY/api:1" >/dev/null
"$KEG" push api:2 "$REGISTRY/api:2" >/dev/null
echo "==> deploy api:1 (health-gated)"
"$FLEET" apply -f "$D/03-health-and-rollout.yaml"; wait_ready api 1
wait_url "http://127.0.0.1:8080/healthz" 15 >/dev/null
echo "  /healthz -> $(curl -s http://127.0.0.1:8080/healthz)"
echo "  GET /    -> $(curl -s http://127.0.0.1:8080/ | head -1)"
echo "==> rolling update to api:2 (only advances as the new replica passes its health check)"
sed 's#api:1#api:2#' "$D/03-health-and-rollout.yaml" | "$FLEET" apply -f /dev/stdin
sleep 8
echo "  GET /    -> $(curl -s http://127.0.0.1:8080/ | head -1)   (now v2)"
echo "==> how far the roll got"
"$FLEET" rollout status api
