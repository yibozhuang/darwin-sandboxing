#!/bin/sh
# SPDX-License-Identifier: MIT

# RBAC = role-based + namespace-scoped access control. Cluster tokens have a role
# (admin writes / viewer reads); namespace tokens are tenants — full access within ONE
# namespace, denied everywhere else. This runs its OWN tokened server (the shared dev
# cluster is open) and demonstrates both.
EX_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$EX_DIR/lib.sh"
S=http://127.0.0.1:7091
ADMIN=admin-secret; VIEWER=viewer-secret; TA=team-a-secret; TB=team-b-secret

echo "==> start a tokened control plane on :7091 (admin, viewer, + two tenants)"
"$FLEET" server --listen 127.0.0.1:7091 --agent \
    --token "$ADMIN" --viewer-token "$VIEWER" \
    --ns-token "team-a:$TA" --ns-token "team-b:$TB" \
    --data-dir "$HOME/.fleet/rbac" >"$HOME/.fleet/rbac.log" 2>&1 &
SRV=$!
wait_url "$S/healthz" 20 >/dev/null || { echo "server didn't start"; exit 1; }

code() { curl -s -o /dev/null -w "%{http_code}" "$@"; }
APP='{"kind":"App","metadata":{"name":"site"},"spec":{"image":"x:1","replicas":1}}'
AUTH() { echo "Authorization: Bearer $1"; }

echo
echo "ROLES (cluster-wide tokens):"
echo "  no token,     GET  /api/v1/apps        -> $(code "$S/api/v1/apps")   (401)"
echo "  viewer,       GET  /api/v1/apps        -> $(code -H "$(AUTH $VIEWER)" "$S/api/v1/apps")   (200 read)"
echo "  viewer,       POST /api/v1/apps        -> $(code -X POST -H "$(AUTH $VIEWER)" -H "content-type: application/json" -d "$APP" "$S/api/v1/apps")   (403 read-only)"
echo "  admin,        POST /api/v1/apps        -> $(code -X POST -H "$(AUTH $ADMIN)" -H "content-type: application/json" -d "$APP" "$S/api/v1/apps")   (201 writes)"

echo
echo "MULTI-TENANCY (namespace-scoped tokens):"
echo "  tenant-a, create App in team-a         -> $(code -X POST -H "$(AUTH $TA)" -H "content-type: application/json" -d "$APP" "$S/api/v1/apps/team-a")   (201 — own namespace)"
echo "  tenant-a, list team-a                  -> $(code -H "$(AUTH $TA)" "$S/api/v1/apps/team-a")   (200)"
echo "  tenant-a, read team-a/site             -> $(code -H "$(AUTH $TA)" "$S/api/v1/apps/team-a/site")   (200)"
echo "  tenant-a, create App in team-b         -> $(code -X POST -H "$(AUTH $TA)" -H "content-type: application/json" -d "$APP" "$S/api/v1/apps/team-b")   (403 — NOT your namespace)"
echo "  tenant-a, list ALL namespaces          -> $(code -H "$(AUTH $TA)" "$S/api/v1/apps")   (403 — cluster-wide denied)"
echo "  tenant-b, read team-a/site             -> $(code -H "$(AUTH $TB)" "$S/api/v1/apps/team-a/site")   (403 — other tenant)"
echo "  admin,    read team-a/site             -> $(code -H "$(AUTH $ADMIN)" "$S/api/v1/apps/team-a/site")   (200 — cluster admin sees all)"

kill "$SRV" 2>/dev/null; sleep 1; kill -9 "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null
rm -rf "$HOME/.fleet/rbac"
echo "(stopped the RBAC demo server)"
