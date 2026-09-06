<!-- SPDX-License-Identifier: MIT -->

# 01 · Hello App — the minimal e2e loop

The smallest possible deployment, and a template for every other example: **build an
image, push it to the registry, deploy it, watch it run.**

```
hello.sh   ── a long-running script that prints a heartbeat
Dsbxfile   ── packages it as the `hello:1` image
01-hello-app.yaml ── the fleet App (image + replicas)
run.sh     ── build → push → deploy → verify
```

## Run it

```sh
# from fleet/examples/: ./up.sh   (starts the cluster + registry)
cd 01-hello-app && ./run.sh
```

`run.sh` does, in order:

```sh
keg build -f Dsbxfile -t hello:1            # -> hello:1 in the local store
keg push hello:1 127.0.0.1:5001/hello:1     # -> the in-cluster registry
fleet apply -f 01-hello-app.yaml            # image: 127.0.0.1:5001/hello:1
fleet get apps                              # hello 3/3
fleet logs hello                            # heartbeats from all 3 replicas
```

## What happened

The scheduler placed 3 replicas on the (one) ready node; the agent **pulled** the image
from the in-cluster registry and ran each replica as a dsbx sandbox. `fleet logs` fetches
each replica's stdout from the node running it.

Scale it, then watch it converge:

```sh
fleet scale hello 5
fleet get apps          # hello 5/5
fleet describe app hello
```
