<!-- SPDX-License-Identifier: MIT -->

# 07 · Peer-to-peer stateful cluster

This is the case that *drives* fleet's networking. A clustered database (Redis Cluster,
Cassandra) assumes **"I own an IP, I listen on my standard ports, I announce that IP:port
to my peers."** fleet gives every replica its **own overlay IP** and binds its **standard
ports** on it, reachable fleet-wide — so replicas gossip peer-to-peer whether co-located
or spread across nodes. No `$PORT` games, no per-node NodePorts.

```sh
cd 07-stateful-cluster && ./run.sh
```

`run.sh` deploys 3 members, each with its **own persistent volume**. They'd discover each
other via the Service (`redis.fleet` → all member IPs, plain A-records).

## The networking (needs the overlay / sudo)

Per-replica IPs + the cross-node overlay need root:

```sh
sudo fleet server --agent --overlay …    # each replica gets its own 100.64.x.y
```

Then all 6 replicas bind `6379`/`16379` on their **own** IPs (no collisions), and the
overlay carries traffic between nodes. Each replica's volume is sticky to its node; the
cluster replicates at the app layer, so a lost node degrades but doesn't lose data. See
[../docs/networking.md](../../docs/networking.md).
