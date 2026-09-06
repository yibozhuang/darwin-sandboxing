<!-- SPDX-License-Identifier: MIT -->

# 05 · Scheduling — priority, node-label placement, cross-App affinity

Placement **strategy** is a cluster-wide scheduler setting, *not* an App field (the
control plane packs holistically — see [../docs/api.md](../../docs/api.md)). An App only
controls **where it's eligible** — a `placement` node-selector, an `affinity` relative to
other Apps — and its **priority**.

```sh
cd 05-scheduling && ./run.sh
```

Three apps, same image:

```
batch              3/3   ← low priority, runs
inference          0/2   ← requires gpu=true nodes; none exist, so it stays PENDING
latency-sensitive  0/1   ← requires a node with no `batch` replica; on one node, none
```

`inference` staying `0/2` is the point: its `placement: { gpu: "true" }` selector matches
no node, so the scheduler leaves it pending rather than placing it somewhere ineligible.
On a node labelled `gpu=true` it would schedule — and, being higher priority, claim
scarce capacity ahead of `batch` (preempting a batch replica if needed).

> Preemption respects both hard constraints: a high-priority replica only preempts onto a
> node it is actually eligible for, by label *and* by a `required` affinity.

## Cross-App affinity

`affinity` places an App relative to **other Apps** in its own namespace:

```yaml
spec:
  affinity:
    with: [cache]        # prefer nodes already running a replica of `cache`
    awayFrom: [batch]    # prefer nodes running no replica of `batch`
    required: true       # hard: no such node -> the replica stays pending
```

`latency-sensitive` above uses the hard form, which is why it stays `0/1` on a
single-node cluster. Without `required` it is a preference: the scheduler places it
anyway, but off `batch`'s node whenever one is available — a soft affinity outranks the
cluster's own pack/balance/spread blend and loses only when nothing satisfies it.

Spreading an App's *own* replicas needs no declaration; the scheduler always does that.
