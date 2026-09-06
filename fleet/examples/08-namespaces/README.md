<!-- SPDX-License-Identifier: MIT -->

# 08 · Namespaces — grouping per team / environment

Most kinds are namespaced. A resource lives in `metadata.namespace` (default `default`);
client commands take `-n <namespace>`.

```sh
cd 08-namespaces && ./run.sh
```

The manifest creates a `team-payments` namespace and a `checkout` App in it. `run.sh`
shows `checkout` is **absent** from `default` and **present** in `team-payments`:

```sh
fleet get apps                    # no checkout
fleet -n team-payments get apps   # checkout 2/2
```

Namespaces are the unit of grouping + (later) tenancy/quota. Labels
(`labels: { team: payments }`) give you an orthogonal way to select across namespaces.
