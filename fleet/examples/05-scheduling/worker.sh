#!/bin/sh
# SPDX-License-Identifier: MIT

echo "[$FLEET_APP] replica $FLEET_REPLICA started (priority-scheduled by the cluster)"
while true; do sleep 20; echo "[$FLEET_APP] $FLEET_REPLICA working..."; done
