#!/bin/sh
# SPDX-License-Identifier: MIT

# A stand-in for a clustered DB node (Redis/Cassandra). Each replica keeps its own volume
# and would gossip with peers on its OWN IP + standard ports (see README: needs the overlay).
DATA=${DATA_DIR:-/tmp/cluster}; mkdir -p "$DATA"
echo "[$FLEET_REPLICA] cluster member up; data at $DATA; peers discovered via redis.fleet"
while true; do sleep 30; echo "[$FLEET_REPLICA] alive, serving on standard ports"; done
