#!/bin/sh
# SPDX-License-Identifier: MIT

# How a CLIENT consumes a custom resource: it's just the generic REST API — the same
# endpoints/verbs as built-in kinds. No SDK, no per-kind code.
SERVER=${FLEET_SERVER:-http://127.0.0.1:7070}
echo "--- list all CronJobs (GET /api/v1/cronjobs) ---"
curl -s "$SERVER/api/v1/cronjobs" | python3 -m json.tool | head -20
echo "--- create one over REST (POST) ---"
curl -s -X POST "$SERVER/api/v1/cronjobs" -H 'content-type: application/json' -d '{
  "kind":"CronJob","metadata":{"name":"hourly-sync"},
  "spec":{"schedule":"0 * * * *","image":"sync:1"}
}' >/dev/null && echo "created hourly-sync"
echo "--- get one by name (GET /api/v1/cronjobs/default/hourly-sync) ---"
curl -s "$SERVER/api/v1/cronjobs/default/hourly-sync" | python3 -c "import sys,json;d=json.load(sys.stdin);print('  name:',d['metadata']['name'],'schedule:',d['spec']['schedule'])"
echo "--- watch for changes (SSE stream, first event then stop) ---"
curl -s -N "$SERVER/api/v1/cronjobs?watch=1" | head -c 200; echo
