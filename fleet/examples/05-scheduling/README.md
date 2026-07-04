# 05 · Scheduling — priority + node-label placement

Placement **strategy** is a cluster-wide scheduler setting, *not* an App field (the
control plane packs holistically — see [../docs/api.md](../../docs/api.md)). An App only
controls **where it's eligible** (`placement` node-selector) and its **priority**.

```sh
cd 05-scheduling && ./run.sh
```

Two apps, same image:

```
batch       3/3   ← low priority, runs
inference   0/2   ← requires gpu=true nodes; none exist, so it stays PENDING
```

`inference` staying `0/2` is the point: its `placement: { gpu: "true" }` selector matches
no node, so the scheduler leaves it pending rather than placing it somewhere ineligible.
On a node labelled `gpu=true` it would schedule — and, being higher priority, claim
scarce capacity ahead of `batch` (preempting a batch replica if needed).

> Preemption respects the selector: a high-priority replica only preempts onto a node it
> is actually eligible for.
