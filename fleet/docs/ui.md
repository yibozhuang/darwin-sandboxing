<!-- SPDX-License-Identifier: MIT -->

# fleet web dashboard

A browser dashboard over the [REST API](api.md), served by the control plane itself at
`/`. Source in [`fleet/ui`](../ui); the built bundle is compiled **into the `fleet`
binary**, so there is nothing extra to deploy and no way for the dashboard and the
cluster it points at to be different versions.

**It is read-only.** The dashboard observes the cluster; `fleet` changes it. See
[Read-only, on purpose](#read-only-on-purpose).

```sh
make ui          # build the dashboard into fleet/ui/dist (needs node)
make release     # build the binaries, embedding whatever make ui produced
fleet server     # then open http://127.0.0.1:7070
```

`cargo build` and `cargo test` **do not need node.** `fleet-server`'s `build.rs` writes
a placeholder page when `fleet/ui/dist` is absent, so a fresh clone compiles and runs;
the placeholder says so and the API is unaffected. Only `make ui` and the release
workflow need a node toolchain.

## Stack

React 19 + TypeScript (strict), Vite, Tailwind v4, TanStack Query/Virtual, js-yaml.
The whole bundle is ~113 KB gzipped and fetches nothing from a third party.

## Pages

| Page | What it is |
|---|---|
| Overview | The cluster rollup — one `/api/v1/summary` request, no lists |
| Apps | Every App with ready/placed counts; detail shows spec, the placement map, logs, and its events |
| Replicas | Every replica, the node it landed on, and **what it is measured to be using**; filterable by node or app |
| Nodes | Every Node with committed-vs-capacity; detail shows capacity, labels, and **what each app running there is using** (with what it reserves beneath) |
| Networking | Services + their live endpoints, **Ingresses**, and NetworkPolicies |
| Events | The event stream, filterable, warnings-only toggle |
| *everything else* | Generated — see [Any kind, including yours](#any-kind-including-yours) |

Services, Ingresses and NetworkPolicies share one page because they are one story read
top to bottom: an Ingress opens an external port and forwards to a Service; the Service's
endpoints are wherever that App's ready replicas are; a NetworkPolicy says who may reach
them. As three separate nav entries they read as unrelated lists of names. None of the
three therefore appears under *Resources* — two nav entries onto the same objects is
worse than one page that is slightly longer.

## Replicas are derived, not stored

fleet has no Replica object and no per-sandbox object — an App's placement is one compact
`{replica: node}` map in its status, which is what keeps object count tied to apps rather
than sandboxes. So the Replicas page and the Node page's "running here" panel are both
*computed* from the App list ([`api/replicas.ts`](../ui/src/api/replicas.ts)), costing one
read rather than one per replica.

Two consequences. Replicas sort numerically (`web-2` before `web-10`), because the index
is parsed rather than compared as text. And **readiness is shown per App, never per
replica**: the control plane knows which replicas passed their health check — it is in
the in-memory liveness set — but publishes only a `readyReplicas` count, so a per-row
verdict would be invented. The Node panel groups by app rather than listing replica names
flat, since a node running eight replicas of one app is a different thing to understand
than one running eight different apps.

## A roll is shown as a count, not a bar

An App part-way through a rolling update gets one pill on its detail page — `rolling 1/3`,
or `canary held 2/3` when a canary is deliberately holding the rest back. The number is
`status.updatedReplicas`: what the *nodes* report running the current spec, not a guess
from timestamps. Same rule as readiness above — it is a per-App count, so there is no
per-replica "old/new" badge to invent.

`canary held` is distinguished from `rolling` because the two need opposite responses: one
resolves itself, the other waits for `fleet rollout promote`. That distinction is computed
from the spec (`canary` as a percentage of `replicas`) rather than published as a field,
which is the one bit of rollout logic the dashboard restates — keep it in step with
`AppSpec::canary_limit`.

## The Overview leads with a verdict

The first question an operator has is "is anything wrong", and a grid of counters makes
them work that out themselves. So the page opens with a sentence — *Everything is
running* / *2 apps degraded* — and the reason under it. Unplaced replicas read as
critical (the cluster cannot satisfy what was asked of it); placed-but-not-ready and
not-ready nodes read as warnings, since those often recover on their own.

The counters below are each a link to the page behind them. Degraded apps say **why**
they are degraded — "no node fits the rest" vs "placed, not passing health checks" — as
those are different problems with different fixes.

On a cluster with nothing in it, the page teaches instead: what fleet is, that this
dashboard is read-only, and the three commands that get you from nothing to a running
app. That path is also every newcomer's first screen.

## Read-only, on purpose

There is no create, update or delete anywhere — **not in the pages, and not in the API
client either**. `src/api/client.ts` exposes `summary`, `kinds`, `version`, `list`,
`listAll`, `get` and `logs`, and nothing else; a test asserts that surface exactly, so a
write verb cannot quietly reappear and no future page can mutate by accident.

Two consequences worth stating. There is **no exec terminal**: `…/exec` runs arbitrary
commands inside a sandbox, so a browser terminal would turn any XSS, or any borrowed
session, into arbitrary code execution across the cluster. And scaling, cordoning,
draining and deleting stay with `fleet` — where they are already audited, scriptable,
and gated by the same RBAC.

Logs are the one thing fetched on demand rather than on page load: `GET
…/apps/{ns}/{name}/logs` fans out to every node the App runs on, so the App page asks
only when the operator does.

## Any kind, including yours

fleet's kinds are dynamic — a `ResourceDefinition` POSTed at runtime becomes routable at
`/api/v1/{plural}` with the same verbs and watch, no server rebuild. A dashboard with a
hardcoded page per kind would be permanently one step behind that.

So the sidebar's lower half is **generated from `/api/v1/kinds`**, and `/r/{plural}` and
`/r/{plural}/{namespace}/{name}` render any object from the envelope alone: metadata,
a spec summary in the list, and the full spec and status as YAML on the detail page. A
custom kind is browsable the moment it is registered.

Cluster-scoped objects have an empty namespace, which cannot be a URL segment, so those
links carry `-` instead.

## The types are generated, and that is the point

```
Rust types  --make openapi-->  docs/openapi.yaml  --npm run gen:api-->  src/api/schema.d.ts
```

Change `AppSpec` in Rust, and `tsc` fails in the dashboard. CI enforces both links: a
test asserts `openapi.yaml` is current, and the `web-ui` job asserts `schema.d.ts` is.
Regenerate with:

```sh
make openapi && (cd fleet/ui && npm run gen:api)
```

What generation can't cover is the envelope's `spec`/`status`, which are free-form JSON
on the server — that genericity is what lets a custom kind be served with no rebuild.
[`src/api/types.ts`](../ui/src/api/types.ts) re-attaches the typed specs to the envelope
by hand. It is the one hand-maintained seam, kept small deliberately.

Two shapes are easy to get wrong because getting them wrong is *silent*: field names are
**snake_case** (`resource_version`, `creation_timestamp`, not the camelCase forms), and
`creation_timestamp` is **unix seconds as a string**, not RFC 3339. Reading the wrong
key yields `undefined` and renders a blank column rather than an error.

## Scale: the page never lists the cluster

The overview draws from a single [`GET /api/v1/summary`](api.md#the-cluster-rollup-apiv1summary)
— a bounded response whose size does not grow with the cluster. Listing every Node to
render a handful of numbers is tens of megabytes at 5000 nodes. A test asserts the
overview issues exactly that one request and no list calls; if that regresses, the page
stops working at scale.

Object tables page with `?limit=`/`?continue=` and virtualize their rows above 100, so a
5000-node table is a few dozen DOM nodes rather than five thousand. Per-node allocation is
opt-in (`?allocation=true`) because it costs a walk of every App's placement map — the
Nodes page asks for it, on both the list and a single node, because the committed-vs-
capacity column is the reason to open that page.

## Zeroes that are not bugs

Three states look identical if the page does not distinguish them, and all three came up
in practice:

- **`0.0 cores of 42.0 cores committed`** — the cluster's Apps declare no `resources`.
  `cpu`/`memory` are `Option`s; an App without them is *unconstrained*, and the scheduler
  places it without reserving anything. The meter says so rather than showing an empty
  bar on a busy cluster.
- **`—` in a per-replica CPU or memory cell** — nothing *measured* that sandbox: an older
  agent, a runtime that cannot sample, or a sandbox that is not running. Never drawn as
  `0`, which would claim the workload is idle.
- **`—` for a node's committed capacity** — the control plane did not report an
  allocation at all, which means it is older than this dashboard (see above). Different
  from zero, and never rendered as `0%`.

The fix for the first of these is not a dashboard change: reserved and measured are
different numbers ([api.md → Measured utilization](api.md#measured-utilization)), so the
pages show **measured** figures as the headline — a cluster whose Apps declare no
`resources` reserves nothing and can still be flat out — with the reservation beneath as
context. The Overview's meters, a node's *in use now*, its per-app table, and the Replicas
list all read this way.

## Live updates

Every kind supports `?watch=true` (Server-Sent Events). The client is
[`src/api/watch.ts`](../ui/src/api/watch.ts), and it reads the stream with `fetch` rather
than using `EventSource`.

That is not a preference. **`EventSource` cannot send an `Authorization` header.** The
alternatives are a token in the query string — where it lands in server logs, browser
history and `Referer` — or a cookie session, which drags CSRF protection onto every
mutating verb. Parsing SSE frames costs about sixty lines and keeps the bearer header,
an `AbortSignal`, and honest control over reconnection (exponential backoff with jitter,
so a control-plane restart doesn't make every open dashboard reconnect in lockstep).

The contract is list-then-watch: snapshot with `resource_version`, then apply events. On
a drop the client re-lists rather than resuming mid-stream — fleet's watch is a live tail
with no historical replay, so a fresh snapshot is the only way to close the gap.

**If the stream does not open within a few seconds, the page polls instead** and the
badge reads *polling* rather than *live*. A proxy that withholds response headers until
the first body byte — `npm run dev`'s does — makes a perfectly good connection
indistinguishable from one that never opened, which previously left the badge stuck on
*connecting* forever on a quiet cluster. Falling back keeps the data current and says
which mode it is in; polling stops as soon as a stream does open.

## When the control plane can't be read

Three behaviours, deliberately distinct:

- **No data yet, and a request failed** — the page says so, with the reason and a
  **Retry**. Not a spinner: a query that fails can sit in `pending` with `error` still
  null (TanStack pauses a retrying fetch), so pages read `loadError`, which also
  surfaces the *last attempt's* failure. That is why this reports the problem after one
  failed request rather than when the retry budget runs out.
- **Data on screen, refresh now failing** — the last known state stays, with a
  "Not updating" banner. A blank page helps nobody, but stale numbers must not be
  presented as current.
- **Polling has stopped** — once a query settles into an error it stops retrying on its
  own, so recovery is an explicit Retry, which invalidates every query (after an outage
  every page is equally stale, not just the one in front of you).

The query layer is also pinned online (`onlineManager.setOnline(true)` +
`networkMode: "always"`). The browser's online/offline signal describes reachability of
the *internet*, which says nothing about a control plane on localhost or a LAN — and
when TanStack believes the page is offline it pauses every query silently.

## Nothing may park on a spinner

Every loading state in this dashboard has to be able to end. The query layer can leave a
request in a state that never settles — `status: "pending"` with **both** `error` and
`failureReason` null — when it decides the page is offline and pauses before the request
is ever made. Nothing about such a query says it will never answer.

That is survivable on a panel; it is fatal at the entry point, where one probe gates the
whole app and there is no navigation to escape to. So the probe pins
`networkMode: "always"`, treats a `paused` fetch as stalled, and its spinner says what it
is waiting for and admits after five seconds that it is taking too long.

The general rule: **read `loadError`, never `error` alone, and never key a screen on
`isPending` by itself.**

## Auth

The token lives in `sessionStorage`, scoped to the one tab and cleared when it closes.
It is never placed in a URL. The login screen appears when the API answers 401 — a
cluster with no tokens configured is open and never reaches it.

The UI reads the role out of the token's own prefix to label the session. **That is
cosmetic, not a boundary**: the token is the client's own and could claim anything. Every
real check is server-side, and the UI treats a 403 as the truth. A namespace-scoped tenant
is refused `/api/v1/summary` by design (it is cluster-wide data), so the overview explains
that rather than rendering an empty cluster.

Pages are served with a strict `Content-Security-Policy` — everything is same-origin, so
the policy is "nothing else" — plus `nosniff`. `frame-ancestors 'none'` stops another site
embedding the dashboard to read a logged-in operator's cluster through their session.

## Serving

Everything outside `/api/` is public: the compiled-in bundle, and the client-side routes
that reload into it (`/apps/default/web` must return the app, not a 404). That is why
`is_guarded_path` in `fleet-server` is stated as the **guarded** set rather than the open
one — enumerating client routes there would mean a page added yesterday 401s today.

It is safe for exactly one reason: nothing outside `/api/` serves cluster data. **So the
rule for adding a route is that anything touching cluster state belongs under `/api/`,**
where it is guarded by default.

Hashed asset URLs are cached forever (`immutable`); `index.html` is never cached, since
it names the current bundle and a stale copy pins a browser to one the binary no longer
contains.

## Working on it

```sh
cd fleet/ui
npm ci
npm run dev        # or `make ui-dev` from the repo root
npm run test       # vitest
make ui-check      # what CI runs: type drift + tsc + eslint + vitest
```

### Pointing at an older control plane

`/api/v1/summary`, `?allocation=true` and list paging all shipped **with** this
dashboard. Against a control plane built before them:

- the Overview says so, rather than showing the API's own answer. An unknown path under
  `/api/v1/` falls through to the generic `/api/v1/{plural}` route, so a missing endpoint
  reports as **`unknown kind 'summary'`** — a message about resource kinds, for something
  that is not one;
- Nodes shows `—` for committed capacity, never `0%`. A server that honours
  `?allocation=true` always answers, sending zeros for an idle node, so a *missing*
  allocation means the parameter was ignored. Printing 0% there would report a full node
  as idle;
- everything else works, since paging and the typed statuses degrade to the old
  behaviour on their own.

The fix is to upgrade the control plane — the dashboard is compiled into the same binary,
so a deployed `fleet` never disagrees with the dashboard it serves. Only `npm run dev`,
which deliberately points at a remote cluster, can produce the skew.

### Zeroes that are not bugs

Three states look identical if the page does not distinguish them, and all three came up
in practice:

- **`0.0 cores of 42.0 cores committed`** — the cluster's Apps declare no `resources`.
  `cpu`/`memory` are `Option`s; an App without them is *unconstrained*, and the scheduler
  places it without reserving anything. The meter says so rather than showing an empty
  bar on a busy cluster.
- **`—` in a per-replica CPU or memory cell** — nothing *measured* that sandbox: an older
  agent, a runtime that cannot sample, or a sandbox that is not running. Never drawn as
  `0`, which would claim the workload is idle.
- **`—` for a node's committed capacity** — the control plane did not report an
  allocation at all, which means it is older than this dashboard (see above). Different
  from zero, and never rendered as `0%`.

The fix for the first of these is not a dashboard change: reserved and measured are
different numbers ([api.md → Measured utilization](api.md#measured-utilization)), so the
pages show **measured** figures as the headline — a cluster whose Apps declare no
`resources` reserves nothing and can still be flat out — with the reservation beneath as
context. The Overview's meters, a node's *in use now*, its per-app table, and the Replicas
list all read this way.

## Live updates look broken in `npm run dev` until something changes

The dev proxy does not flush response headers until the first byte of the body, so a
watch stream on a quiet kind leaves the badge on *connecting* until an event happens.
Served from the binary the headers arrive immediately and the badge reads *live* — this
is a dev-proxy artifact, not a bug in the watch client.

### The dev server needs a control plane to talk to

`npm run dev` serves the page but **not** the API, so it proxies `/api` to a real control
plane. The target is resolved the way the CLI resolves it — `$FLEET_SERVER`, then the
`server` field of `~/.fleet/config.toml`, then `http://127.0.0.1:7070`:

```sh
make ui-dev                                   # -> whichever cluster `fleet get` talks to
FLEET_SERVER=https://node-a:7070 make ui-dev  # any other cluster
```

Reading the config file is what makes the first form work at all: the CLI does not
*export* anything, it loads that file into its own environment at startup. A machine
where `fleet get nodes` works every day still has no `FLEET_SERVER` in its shell. Only
the `server` field is read — the token in that file is the browser's to ask for.

The dashboard then shows its login screen, since a cluster with tokens configured
answers 401. Paste the same token; it is kept for that tab only.

It prints the target on startup. HTTPS works without extra setup: the proxy does not
verify the certificate, because a fleet cluster's is signed by its own CA.

If nothing is listening, the proxy answers **502 with a message naming the target**, and
the dashboard shows it — including how to point it somewhere else. It does not sit on a
spinner, which is what it used to do.
