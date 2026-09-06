#!/bin/sh
# SPDX-License-Identifier: MIT

EX_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$EX_DIR/lib.sh"
D="$EX_DIR/02-web-service-and-ingress"
echo "==> build the shared base image + this App on top of it, push"
ensure_httpbase
build_and_push "$D" web:1 >/dev/null
echo "==> deploy (App + Service + Ingress)"
"$FLEET" apply -f "$D/02-web-service-and-ingress.yaml"
wait_ready web 1
echo "==> the web replica binds the host loopback — curl it directly:"
if wait_url "http://127.0.0.1:8080/" 15; then
    curl -s http://127.0.0.1:8080/; echo
    echo "OK. Service + endpoints:"; "$FLEET" get services
else
    echo "not reachable — see: fleet logs web"; exit 1
fi
