# 09 · Custom resources — define + consume

Extend the API with your own kind, **no server rebuild**. Apply a `ResourceDefinition`
and the new kind is immediately routable at `/api/v1/<plural>` with the *same* verbs,
watch, and `fleet get/apply` as the built-ins — spec/status are free-form JSON.

```sh
cd 09-custom-resource && ./run.sh
```

## Defining it

```yaml
kind: ResourceDefinition
metadata: { name: cronjobs }
spec: { kind: CronJob, plural: cronjobs, namespaced: true }
```

Then `CronJob` objects work like any built-in:

```sh
fleet apply -f 09-custom-resource.yaml   # defines CronJob + creates one
fleet get cronjobs                       # nightly-report ...
fleet describe cronjob nightly-report
```

## Consuming it (how clients use custom resources)

There's **no per-kind SDK** — a client uses the same generic REST surface as for built-in
kinds. [`consume.sh`](consume.sh) shows it with plain `curl`:

| Operation | Request |
|---|---|
| list | `GET  /api/v1/cronjobs` |
| get | `GET  /api/v1/cronjobs/<ns>/<name>` |
| create | `POST /api/v1/cronjobs` |
| update | `PUT  /api/v1/cronjobs/<ns>/<name>` |
| delete | `DELETE /api/v1/cronjobs/<ns>/<name>` |
| watch | `GET  /api/v1/cronjobs?watch=1` (SSE stream of changes) |

So an operator/controller for a custom kind is just a client that **watches** its objects
and acts on them — exactly how fleet's own built-in controllers work.
