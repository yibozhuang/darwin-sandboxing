#!/bin/sh
# RBAC = role-based access control. Admin tokens may mutate; viewer tokens are GET-only.
# This runs its OWN server with tokens configured (the shared dev cluster is open), then
# shows admin write / viewer read-only / unknown-token rejected.
EX_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$EX_DIR/lib.sh"
S=http://127.0.0.1:7091
ADMIN=admin-secret; VIEWER=viewer-secret
echo "==> start a tokened control plane on :7091"
"$FLEET" server --listen 127.0.0.1:7091 --agent \
    --token "$ADMIN" --viewer-token "$VIEWER" --data-dir "$HOME/.fleet/rbac" \
    >"$HOME/.fleet/rbac.log" 2>&1 &
SRV=$!
wait_url "$S/healthz" 20 >/dev/null || { echo "server didn't start"; exit 1; }

code() { curl -s -o /dev/null -w "%{http_code}" "$@"; }
echo
echo "  no token,     GET  /api/v1/apps  -> $(code "$S/api/v1/apps")            (expect 401)"
echo "  viewer token, GET  /api/v1/apps  -> $(code -H "Authorization: Bearer $VIEWER" "$S/api/v1/apps")            (expect 200 — reads allowed)"
echo "  viewer token, POST /api/v1/apps  -> $(code -X POST -H "Authorization: Bearer $VIEWER" -H 'content-type: application/json' --data-binary @"$EX_DIR/10-rbac/app.yaml" "$S/api/v1/apps")            (expect 403 — viewer can't write)"
echo "  admin token,  POST /api/v1/apps  -> $(code -X POST -H "Authorization: Bearer $ADMIN" -H 'content-type: application/json' -d '{"kind":"App","metadata":{"name":"rbac-demo"},"spec":{"image":"hello:1","replicas":1}}' "$S/api/v1/apps")            (expect 200 — admin writes)"
echo "  bad token,    GET  /api/v1/apps  -> $(code -H "Authorization: Bearer nope" "$S/api/v1/apps")            (expect 401)"
echo "  open,         GET  /healthz      -> $(code "$S/healthz")            (expect 200 — always open)"

echo
echo "==> the CLI passes a token via \$FLEET_TOKEN:"
FLEET_SERVER=$S FLEET_TOKEN=$VIEWER "$FLEET" get apps 2>&1 | head -2

kill "$SRV" 2>/dev/null; sleep 1; kill -9 "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null
rm -rf "$HOME/.fleet/rbac"
echo "(stopped the RBAC demo server)"
