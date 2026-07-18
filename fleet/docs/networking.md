# Networking model

fleet gives every sandbox its **own IP address** and lets it listen on its **standard
ports**, reachable from anywhere in the cluster. That single decision is the whole model.

## Why: run anything unmodified

A 12-factor webservice is happy to be told "listen on `$PORT`." A **Redis Cluster**,
**Postgres**, or **Cassandra** replica is not — it assumes *"I own an IP, I listen on my
standard port, and I announce that IP:port to my peers."* You can't tell it "you're
actually node-7 on port 31042."

So the contract is: **each sandbox = one real IP + its real ports, routable fleet-wide.**
Co-located replicas don't collide because each has its own IP — the macOS-native
equivalent of a per-pod network namespace. This is what lets fleet run stateful clusters,
not just cooperative webapps.

## The stack

Networking is five layers. Each answers one question and is built independently; the
addressing model (L0) is identical whether an IP is local, on the LAN, or on the overlay —
only *reach* changes.

| Layer | Question | How |
|---|---|---|
| **0 · Address** | Does each sandbox have its own IP + ports? | per-sandbox IP + a `bind()` interposer |
| **1 · Reach** | How far do its packets travel? | one `utun` + UDP overlay per node |
| **2 · Discovery** | Find a peer by name → IP | Service endpoints + cluster DNS |
| **3 · Policy** | Who may reach whom? | `NetworkPolicy` → `pf` rules |
| **4 · Ingress** | Outside → app | per-node gateway + `Ingress` |

## L0 · Addressing

Every sandbox gets one IP from its node's subnet and binds its standard ports on it.

macOS has no network namespaces, so a stock server calling `bind(0.0.0.0:8080)` would grab
that port on *every* address and collide with its co-located siblings. fleet injects a
tiny dylib (`DYLD_INSERT_LIBRARIES`) that intercepts `bind()`: when the app asks for
`INADDR_ANY`, it rewrites the address to the sandbox's assigned IP — the app is none the
wiser. This works because every macOS runtime (Go, Python, Rust, Node) routes `bind()`
through libSystem; there are no raw syscalls to slip past it.

> code: `dsbx` bindshim (the dylib) · `fleet-agent::sandbox_ip` (allocate + alias IPs)

## IPAM · who gets which IP

- **Range:** `100.64.0.0/10` (RFC 6598 CGNAT space) — 4.2M addresses that never collide
  with the usual private ranges (`10/8`, `172.16/12`, `192.168/16`).
- **Per node:** the control plane hands each node a `/24` (254 sandboxes). A `/10` holds
  16K such subnets → **16K nodes** before renumbering.
- **Per sandbox:** the agent allocates IPs *within its own `/24`* locally, with **zero
  coordination** — that's the scaler. The control plane only tracks one subnet per node,
  so its bookkeeping scales with nodes, never with sandbox count.

> code: `fleet-server::subnet` (assigns a `/24` per node)

## L1 · Reach (the overlay)

Each node runs **one** overlay interface (a macOS `utun`) carrying its whole `/24`:

- **Cross-node:** a packet to a remote sandbox is read off the utun, wrapped in UDP, sent
  to the peer node, and written into *its* utun — which delivers it to the right
  per-sandbox socket.
- **Intra-node:** two sandboxes on the *same* node talk directly over the local stack and
  **never touch the overlay**. This matters — the dense, high-volume traffic (100+
  co-located replicas) pays no encapsulation cost at all.
- **Demand-driven peering:** a node peers only with the nodes it actually talks to (learned
  from the app graph, resolved on demand, torn down when idle). Peer count tracks the
  *communication graph*, not fleet size — never an N² mesh.

This is the Tailscale / Calico shape: a simple data plane plus a coordinator (fleet's
control plane) that brokers which node reaches which.

> code: `fleet-agent::utun` · `fleet-agent::overlay` · enabled with `fleet agent --overlay`

## L2 · Discovery

Because every replica has its own IP on the *same* standard port, discovery is trivial: a
Service's endpoints are just `<sandbox-ip>:port`, and cluster DNS returns plain
**A-records** — `redis.fleet → [100.64.5.3, 100.64.7.9, …]`. No SRV records, no port
juggling; the client (or the app's own cluster logic) picks a peer.

Agents report their sandbox→IP map in their heartbeat (in-memory, off the durable store);
the service controller turns that into endpoints.

> code: `fleet-server::service` (endpoints) · `fleet-server::dns` (A-records)

## L3 · Policy

Since every sandbox has a real IP, "who may reach whom" is real network policy. A
`NetworkPolicy` names allowed sources (by app / label); the control plane compiles it to
**`pf` rules between IPs** and ships them to the nodes hosting the affected sandboxes. A
targeted app is default-deny inbound; only its `allow_from` apps get through.

> code: `fleet-agent::netpolicy`

## L4 · Ingress

For outside → app traffic, an `Ingress` maps an external host/port to a Service. Each node
runs a small gateway that forwards to its *local* sandboxes (round-robin across the
Service's endpoints); an external DNS or L4 load-balancer spreads clients across the nodes'
gateways. North-south needs no overlay — a gateway only ever talks to local sandboxes.

> code: `fleet-agent::ingress`

## Encryption

The overlay is a **plain UDP tunnel with no encryption** — the target is a trusted
data-center network, and userspace crypto is the main throughput cost on macOS (no kernel
WireGuard).

> **Not yet implemented — run the overlay only on a trusted network.** There is currently no
> overlay encryption (no `--overlay-encryption` flag), so overlay traffic is sent in the
> clear. Because `NetworkPolicy` is enforced by `pf` matching the source IP, an attacker who
> can reach the overlay UDP path could also forge an allowed source and bypass policy. Do not
> run the overlay across an untrusted or cross-DC link until transport encryption lands; until
> then the trusted-network posture is the only supported one. (A future design would wrap the
> same utun data path with an encrypt step — a config flag, not a redesign.)

## When things fail

- **Control plane down** — existing tunnels and `pf` rules keep forwarding; only *new*
  peerings/policies pause until the (Raft-HA) control plane recovers. In-flight traffic is
  unaffected.
- **Node down** — the scheduler reschedules its sandboxes onto live nodes; they get new IPs
  in the survivors' subnets, discovery updates, and peers re-learn the routes.
- **Agent restart** — it re-derives its subnet and re-creates its aliases, tunnels, and
  `pf` rules from the control plane.

## Life of a packet

Two Redis replicas, one on node 1 talking to one on node 7:

1. The client resolves `redis.fleet` → a list of replica IPs and picks `100.64.7.9`.
2. It connects to `100.64.7.9:6379` — the **standard** Redis port, on the peer's own IP.
3. The packet leaves node 1's utun (destination is a remote `/24`), is UDP-wrapped, and is
   sent to node 7.
4. `pf` on node 7 checks the `NetworkPolicy` (source app allowed?), and node 7's utun
   delivers the packet to the replica's socket.
5. Had both replicas been on the *same* node, steps 3–4 collapse into a plain local
   connection — the overlay is never involved.
