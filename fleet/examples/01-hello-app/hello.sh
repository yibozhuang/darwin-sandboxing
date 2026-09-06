#!/bin/sh
# SPDX-License-Identifier: MIT

# The tiniest long-running app: print a heartbeat forever so `fleet logs` has output.
n=0
while true; do
  n=$((n + 1))
  echo "[hello] beat #$n — a fleet App, built by keg, pulled from the in-cluster registry ($(date +%H:%M:%S))"
  sleep 3
done
