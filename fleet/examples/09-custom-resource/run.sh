#!/bin/sh
# SPDX-License-Identifier: MIT

EX_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$EX_DIR/lib.sh"
D="$EX_DIR/09-custom-resource"

echo "==> build the CronJob's workload image (job:1)"
"$KEG" build -f "$D/Dsbxfile.job" -t job:1 >/dev/null && "$KEG" push job:1 "$REGISTRY/job:1" >/dev/null

echo "==> build the Rust controller (cargo) + package it as an image"
( cd "$ROOT" && cargo build --release -p cronjob-controller ) >/dev/null 2>&1
cp "$ROOT/target/release/cronjob-controller" "$D/cronjob-controller"
"$KEG" build -f "$D/Dsbxfile.controller" -t cronjob-controller:1 >/dev/null && "$KEG" push cronjob-controller:1 "$REGISTRY/cronjob-controller:1" >/dev/null

echo "==> define the kind, deploy the controller, create a CronJob"
"$FLEET" apply -f "$D/09-custom-resource.yaml"

echo "==> the controller reconciles the CronJob into a managed App on its own:"
i=0; while [ $i -lt 25 ]; do "$FLEET" get apps 2>/dev/null | grep -q "nightly-report-run" && break; i=$((i+1)); sleep 1; done
sleep 2
"$FLEET" get cronjobs
"$FLEET" get apps | grep -E "NAME|cronjob-controller|nightly-report-run"
echo "==> the controller wrote status back onto the CronJob:"
curl -s "$SERVER/api/v1/cronjobs/default/nightly-report" | python3 -c "import sys,json;print('   status:',json.load(sys.stdin).get('status'))"
echo "==> controller logs:"; "$FLEET" logs cronjob-controller | grep -i cronjob-controller | head -3

echo
echo "==> (clients can also consume the custom resource directly over REST — see consume.sh)"
