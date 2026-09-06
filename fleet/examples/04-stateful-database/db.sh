#!/bin/sh
# SPDX-License-Identifier: MIT

# A stand-in "database" that proves its volume survives restarts + reschedules.
DATA=${DATA_DIR:-/tmp/db}
mkdir -p "$DATA"
n=$(cat "$DATA/boot_count" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$DATA/boot_count"
echo "record written at $(date)" >> "$DATA/records.log"
echo "[db] boot #$n — data dir $DATA (persists across restarts)"
echo "[db] total records persisted: $(wc -l < "$DATA/records.log" | tr -d ' ')"
while true; do sleep 30; done
