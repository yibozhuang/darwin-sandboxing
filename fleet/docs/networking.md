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
| **0 · Address** | Does each sandbox have its own IP + ports? | per-sandbox IP; pre-bound ports + a `bind()` interposer |
| **1 · Reach** | How far do its packets travel? | one `utun` + UDP overlay per node |
| **2 · Discovery** | Find a peer by name → IP | Service endpoints + cluster DNS |
| **3 · Policy** | Who may reach whom? | `NetworkPolicy` → `pf` rules |
| **4 · Ingress** | Outside → app | per-node gateway + `Ingress` |

## L0 · Addressing

Every sandbox gets one IP from its node's subnet and binds its standard ports on it.

macOS has no network namespaces, so a stock server calling `bind(0.0.0.0:8080)` would grab
that port on *every* address and collide with its co-located siblings. fleet injects a
tiny dylib (`DYLD_INSERT_LIBRARIES`) that intercepts `bind()`: when the app asks for a
**wildcard**, it rewrites the address to the sandbox's assigned IP — the app is none the
wiser. This works because every macOS runtime (Go, Python, Rust, Node) routes `bind()`
through libSystem; there are no raw syscalls to slip past it.

**Both wildcards are rewritten, and the IPv6 one carries most of the weight.** macOS
sockets are dual-stack by default (`net.inet6.ip6.v6only = 0`), so a socket bound to `[::]`
also receives IPv4 traffic — for *every* address on the node. Go's
`net.Listen("tcp", ":8080")` and Node's `server.listen(8080)` both bind `[::]`, so an
IPv4-only interposer would leave the common case unprotected: those sandboxes would take
their siblings' ports and receive traffic addressed to the siblings' IPs. A dual-stack
wildcard is therefore pinned to the sandbox's own address in v4-mapped form
(`::ffff:100.64.5.7`), which is the family the overlay actually carries. An `IPV6_V6ONLY`
socket can't take a v4-mapped address, so it gets `DSBX_BIND_IP6` if the sandbox has an
IPv6 address — nothing assigns one yet; that is the seam for an IPv6 overlay.

**Interposition is compatibility, not enforcement — so it is not what the model rests on.**
A dylib can be escaped: `DYLD_INSERT_LIBRARIES` is ignored for Apple platform binaries,
absent for static ones, dropped by a re-exec with a scrubbed environment, and irrelevant to
a program that issues the `bind` syscall directly. There is no way to make injection
mandatory, so the enforcement lives below it, in the kernel.

**Which address a sandbox may SEND from is enforced.** Each sandbox runs as a dedicated uid
derived from its address, and pf carries one rule per sandbox:

```
block drop out quick inet from ! <its IP> to 100.64.0.0/10 user <its uid>
```

The uid is the one thing about a sandbox a workload cannot change — not by swapping the
dylib, clearing its environment, re-execing, or going straight to the kernel with a raw
syscall — and pf matches on it (measured, TCP and UDP alike). So a sandbox cannot put a
neighbour's address on a packet, which is what makes L3's rules trustworthy rather than
decorative, since every one of them matches on a source address. Scoped to the overlay,
because traffic leaving the cluster is sourced from the node's own address by the route.

> **Runtime files live under `/var/db/dsbx/`**, root-owned and
> search-traversable: the staged interposer (`cache/`), unpacked bundles (`containers/`),
> private temp dirs (`tmp/`) and the shared asset cache (`models/`, group-writable + setgid
> so every sandbox can still share it). This is not tidiness. A node's daemons run with
> `HOME=/var/root` (mode `0750`) and `std::env::temp_dir()` is `/var/folders/…/T` (`0700`) —
> **root's private directories are not traversable by anything else**, so a sandbox that
> dropped to its own uid could not reach a file there however that file is owned. Chowning
> is useless when the path to it is closed. The interposer was the dangerous one: dyld skips
> an unreadable dylib *silently*, which would unpin the source address and leave the rule
> above dropping that sandbox's traffic.

**Which address a sandbox may LISTEN on is enforced too — by taking the port away from it.**

The obvious mirror of the rule above is a trap worth recording: `block drop in ... to <ip>
user != <uid>` passes cleanly on UDP, and on a real node drops the *legitimate owner's* TCP
too — a SYN arrives before any connection exists, so pf has no socket whose owner to resolve,
the `!=` matches, and every inbound connection to every sandbox is refused. Seatbelt looks
like a dead end for the same reason pf is: its `local ip` filter rejects any host but `*` or
`localhost`, and `localhost` turns out to mean *any* address the machine holds (measured — it
permits binding the LAN address), so no profile can pin a bind to an address.

So the bind is taken away instead. The agent marks each sandbox with the ports its App
declares (`listen_ports`), dsbx binds those on the sandbox's own address **before** applying
the profile and hands the sockets over, and the profile denies the process **every** IP bind.
Not a list of ports — the operation. Denying only known ports would leave every other one
free to claim on a neighbour's address, which is the hole that shape can't close. So:

- the workload never performs a bind, so no *bind* of its choosing lands anywhere (taking a
  port by another route is covered in the caveat below — this bullet is about `bind`);
- its own port is unbindable too — it arrives as an already-bound descriptor;
- a neighbour's port is unbindable, declared or not, on any address;
- and because Seatbelt checks in the kernel, none of this depends on the dylib. A raw
  `syscall(SYS_bind)`, a scrubbed environment, a static binary or a SIP binary that drops the
  injection all hit the same `EPERM`. Fail-closed: if the handover doesn't happen, the bind
  is refused rather than silently landing on the wildcard.

Two things are deliberately exempt. **Unix sockets** — a blanket deny takes `AF_UNIX` with
it, and where a unix socket may exist is already decided by the write rules (verified: a bind
outside the writable set is refused). And **outbound**, which needs no bind at all: the
interposer pins a source with `connectx` and an `IP_PKTINFO` control message, both of which
set the source address without one.

Costs, honestly: socket options set before `bind` are lost, `SO_REUSEPORT` multi-acceptor
apps collapse onto one socket, and an App must **declare** every port it listens on — an
undeclared one is now refused rather than quietly bound. That is the trade: fail closed.

### `listen_mode: self` — for a workload that cannot be injected into

Everything above depends on the handover reaching the process, and the handover arrives
through the injected interposer. Where the injection cannot happen, nothing else supplies a
socket — the profile denies **every** bind, which is the point — so the workload's own `bind`
returns `EPERM` and it never serves. Measured, on exactly that setup:

```
[dsbx] warning: /bin/sh is SIP-protected, so macOS will strip DYLD_INSERT_LIBRARIES …
bind 0.0.0.0:8080 failed: Operation not permitted (os error 1)
```

Not a rare corner: macOS strips `DYLD_INSERT_LIBRARIES` from any binary carrying the
`restricted` flag, and the stripped environment is inherited by everything that binary goes on
to exec, so an App whose entrypoint is a system shell is in this position however it was
built. It can run and make outbound connections; it cannot listen.

An App declares `listen_mode: self` for that case. The agent then gives each such replica a
**private port that nothing else on the node uses**, tells it where (`PORT`, and
`FLEET_PORT_<published>` per port), permits it to bind that port and nothing else, and
redirects its published port there:

```
rdr inet proto tcp from any to <replica IP> port <published> -> <replica IP> port <private>
```

Callers are unaffected — they still use the published port — so two replicas that both publish
`8080` sit side by side, each reached at its own address on `8080` while listening on `20000`
and `20001` underneath.

**Why the private port is what makes it safe.** Seatbelt can restrict which *port* a process
binds but not which *address* (`local ip` takes only `*` or `localhost`, and `localhost` means
any address the machine holds). So the replica really can bind the wildcard — but on a number
no neighbour uses, so there is no neighbour traffic there to collect. Verified both ways: the
granted port binds, the next one returns `EPERM`, and with no grant at all even the granted one
is refused.

**What it costs, and why it is still opt-in.** The wildcard bind is unavoidable, so the
private port is live on every address the node holds. pf is what bounds it — the port is
confined to its owner's IPv4 address. Loopback, another replica's address, the LAN, and
IPv6 cannot provide another route to the wildcard listener. For TCP and UDP, the rules are:

```
block drop out quick on lo0 inet proto tcp from any to ! <replica IP> port <private>
block drop out quick on lo0 inet6 proto tcp from any to any port <private>
block drop in quick inet proto tcp from any to ! <replica IP> port <private>
block drop in quick inet6 proto tcp from any to any port <private>
```

The outbound checks precede every local pass rule, since a pass could otherwise create state
that bypasses inbound filtering. Reservations persist across reconciles and agent restarts.
Adding an App never renumbers existing listeners. Rules follow the ports actually held by
running replicas until their authorized rollout stops them; exhaustion or a conflicting
published port blocks the new configuration instead of sharing a private port.

What remains is narrower but real: the replica does hold that port against the whole machine,
so nothing else on the node can use that number, and the confinement is a pf rule rather than
something the kernel refuses outright the way it refuses a bind under `handover`. That is why
this stays a per-App choice with `handover` as the default. A replica in handover mode is
given no private port, no redirect, no confinement rule and no extra environment; it publishes
and binds the same port it always did.

> code: `fleet-agent::listenport` · `dsbx::policy::ListenMode` · `AppSpec::listen_mode`

> **What the deny does not cover, measured.** `bind()` is not the only way to take a port.
> `connectx` accepts a source *port*, and Seatbelt classes it as `network-outbound`, so a
> `network-bind` deny never sees it: a sandbox can claim an unheld **UDP** port that way,
> disconnect, and then receive datagrams addressed to it on any local address. Demonstrated
> end to end, so treat it as real.
>
> Three things bound it. It is **UDP only** — the TCP path dies, since `listen()` on such a
> socket returns EINVAL. It only works on a port **nothing already holds** — a bound port
> refuses the claim with `EADDRINUSE`, wildcard and specific address alike. And that is why
> declared ports are safe: dsbx pre-binds each one in *both* socket types before the sandbox
> is confined, so the claim loses the race by construction.
>
> The residual is therefore UDP on ports **no App declared** — the same class of gap as
> before, narrowed to one protocol. Declaring ports is what closes it. A sandbox that needs
> no outbound network at all can be shut completely, since denying `network-outbound` does
> stop `connectx`. Pinned by `a_declared_udp_port_resists_a_connectx_claim`, which asserts
> both halves: declared refuses, undeclared succeeds.
>
> **The precise rule, since "the port is taken" is not quite it:** a sandbox can intercept
> UDP to `<addr>:<port>` **iff nothing holds `<addr>:<port>` specifically**. With
> `SO_REUSEADDR` the claim stops failing and instead sits on `0.0.0.0:<port>` *beside* the
> owner — but macOS delivers to the most specific match, so the owner keeps its traffic and
> the claimant collects only what is aimed at addresses nobody bound. This is why the
> pre-bind uses the sandbox's **own address** and not the wildcard; binding `0.0.0.0` there
> would look equivalent and quietly end the protection. Two further facts worth not
> re-learning: the `<1024` privileged-port rule does **not** apply to this path (a non-root
> uid claimed 53, 80 and 443), so cluster DNS is safe only because the agent already holds
> its port; and no SBPL filter expresses "deny outbound that names a local port" — the one
> that matches, `(local ip "*:*")`, also blocks ordinary `connect`.
>
> The IPv6 form of the claim is **narrower**, not wider: it takes `[::]` and intercepts IPv6,
> but does not receive IPv4 even with `v6only = 0` — where an ordinary `bind([::])` does. So
> it reaches nothing on today's IPv4 overlay, and becomes relevant only if an IPv6 overlay is
> ever added.

> **Loopback is an unrestricted channel out of every sandbox.** A sandbox is a local
> process, so it can dial `127.0.0.1:<anything>` on its node — measured, including from a
> fully managed sandbox with every bind denied. Nothing above covers it: L3 policy is scoped
> to the overlay range, so a loopback destination is outside it by construction. Today that
> costs nothing, because the services listening there are gated on their own — the node
> endpoint requires the control plane's client certificate (`/exec` included), and the
> apiserver requires a token — and in-cluster controllers *rely* on reaching the API this
> way. But it means any unauthenticated loopback service on a node is reachable by every
> workload on it, so "it only listens on loopback" is not an access control here.
>
> It is closable if that trade ever changes: sandboxes run as dedicated uids, and
> `block drop out quick inet from any to 127.0.0.0/8 user <uid>` is valid pf that would cut
> it without touching overlay traffic (sandbox addresses are `100.64/10` aliases, not
> `127/8`). It is deliberately **not** enabled — it would break in-cluster controllers.

**Outbound connections carry the sandbox's address too.** `bind()` decides where a sandbox
*listens*; it says nothing about the source of a connection the sandbox *opens*, and an
unbound socket's source is chosen by the route — which on a node is the overlay gateway,
shared by every sandbox on it. Cross-node traffic would then arrive carrying the *node's*
identity, and L3 policy (which matches source IPs) could neither admit the sandboxes it
named nor tell two co-located ones apart. So the interposer also pins the send path — `connect`,
`sendto` and `sendmsg`: for a destination **inside the overlay range** it binds the source
to the sandbox's own IP first. All three, because a datagram socket often never calls
`connect`, and UDP policy matches on exactly that source.
Only inside that range — an overlay source address on a packet leaving the physical
interface has no return path, so egress to the internet keeps the node's address and works
unchanged. It no longer *binds* to do this: it uses `connectx`'s source endpoint and an
`IP_PKTINFO` control message, neither of which needs a bind, which is what lets the profile
deny every bind above.

> **A workload that shells out to a SYSTEM binary loses its pinning.** `/usr/bin/curl`,
> `/usr/bin/nc` and friends are SIP-protected, so macOS strips `DYLD_INSERT_LIBRARIES`
> before they start: no interposer, no source pinning, and the node's own anti-spoof rule
> then drops their overlay traffic. It presents as a hang, not an error, because `block drop`
> sends no RST. Measured on a live node — it cost three diagnostic runs, because a probe
> built from `curl` or `nc` measures SIP rather than whatever it was aimed at.
>
> An App's own binary, shipped in its image, is not SIP-protected and is injected normally,
> which is why ordinary workloads are unaffected. But anything invoking a system tool to
> reach another sandbox will fail this way. Use a binary from the image.
>
> **The pinning is cooperation, not enforcement — and it is defeatable.** A workload that
> supplies its own `IP_PKTINFO` control message is left alone by the interposer (merging
> into an arbitrary control buffer needs an allocator it does not have), and its chosen
> source goes on the wire. Measured end to end, not theorised: a sandbox whose address was
> `127.0.0.1` sent a datagram that arrived from a different local address. It would not even
> need that trick — a workload can skip the dylib entirely.
>
> So nothing about outbound identity rests on this layer. **The anti-spoof pf rule keyed on
> the sandbox's uid is the whole boundary**, which is why it exists and why it is worth
> keeping honest: a node whose pf rules failed to load has no defence against a forged
> source at all. `a_workload_can_forge_its_source_past_the_interposer` asserts the gap so it
> stays visible.

> code: `dsbx` bindshim (the dylib) · `dsbx::spawn::prebind` + `dsbx::sandbox` (reserve the
> ports, deny the rest) · `fleet-agent::sandbox_ip` (allocate + alias IPs, derive the uid)

## IPAM · who gets which IP

- **Range:** `100.64.0.0/10` (RFC 6598 CGNAT space) — 4.2M addresses that never collide
  with the usual private ranges (`10/8`, `172.16/12`, `192.168/16`).
- **Per node:** the control plane hands each node a `/24` (253 sandboxes: host octets 2–254, with `.1` the node's own overlay gateway). A `/10` holds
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
- **Demand-driven peering:** a node holds a *directory* of every node's endpoint (knowing
  where a node is costs nothing) but **peers** only with the subnets it actually sends to —
  promoted on the first packet, retired after 5 minutes idle. Peer count tracks the
  *communication graph*, not fleet size. In today's plain-UDP data plane a peer is barely
  more than a map entry, so this buys little on its own; it is what keeps a full mesh from
  becoming real N² cost once a peer carries a handshake and session keys (see Encryption).

This is the Tailscale / Calico shape: a simple data plane plus a coordinator (fleet's
control plane) that brokers which node reaches which.

A datagram is accepted only if it is both **for us** — destination in this node's `/24`, so
the node can't be used as a reflector — and **from who it claims**: the source must lie in
the `/24` of the peer it actually arrived from. The second is what stops anything able to
send UDP to the overlay port from forging a packet from *any* sandbox in the cluster, which
would otherwise walk straight through an L3 allow rule. It fails closed: an unrecognised
sender is dropped.

That check defends against a hostile **node**. It cannot defend against a hostile
**workload**, and the difference matters: the socket is bound to `0.0.0.0`, so a sandbox can
send UDP to its own node's overlay port, and a packet forged from a *co-located* sandbox
satisfies the `/24` test by construction. Once forwarded there is no local socket for pf to
attribute, so the forged source is admitted by whatever L3 rule names it. Nothing inside the
overlay can tell those apart, so the boundary is drawn one layer down instead: pf denies
every sandbox uid access to the overlay port. The agent is the only legitimate speaker and it
runs as root, so no workload rule matches it.

### Traffic that leaves without an address

The rule in L0 stops a sandbox putting a *neighbour's* address on a packet. It does not put
the sandbox's *own* address on one, and where the interposer cannot run nothing does: the
kernel picks the source, which for a packet routed out the tunnel is the node's gateway
address. Such a packet is anonymous — the receiving node cannot tell which sandbox sent it,
and every L3 rule matches on a source address.

pf cannot supply the missing identity. Source translation there keys on addresses and ports
only: `nat ... user`, `pass out ... nat-to` and `binat ... user` are all rejected by macOS's
parser, and `nat ... tagged` parses but never matches, because NAT is evaluated *before* the
outbound filter that would set the tag. Keying on the destination does work — give each
sandbox a private view address of each peer — but only for a workload that aims at that
address, which one resolving a **name** does not.

So the sender is identified where the packet already is. The overlay reads and parses every
packet on this path anyway, and `proc_listpids` + `PROC_PIDFDSOCKETINFO` map the source port
back to the process holding that socket, whose uid gives the sandbox's address directly —
the two are derived from each other (L0). The address is written on, and the header and
transport checksums are patched incrementally rather than recomputed, so a packet that
arrived malformed still fails validation at the far end instead of being handed a fresh,
valid checksum over corrupt data.

This is not a new hop. It is the same read the overlay already performs to route the packet;
nothing is proxied and nothing is forwarded that was not being forwarded before. It costs a
lookup per *flow*, cached and reconfirmed against the exact socket it came from, so a
recycled port cannot inherit the previous holder's identity. A packet already carrying a
sandbox address — anything the interposer reached — never reaches the lookup at all.

**Fragments are handled as a datagram, not as packets.** A datagram larger than the tunnel's
1400-byte MTU is split, and only the *first* piece carries a transport header — the rest have
no ports, so nothing identifies their sender. Stamping them differently from the first would
be worse than dropping them, since a receiver cannot reassemble pieces claiming different
senders. So the address decided for the first fragment is remembered for that datagram and
applied to its siblings; all of them leave under one source.

A **miss** is remembered too, briefly, and that is load-bearing rather than tidy: establishing
that nobody owns a port is the expensive case, since it can only be settled by looking at
everything. A workload that sends a burst and exits leaves those packets queued, every one of
them unattributable, and paying for that per packet would stall the single thread carrying the
whole node's traffic — seconds of it, caused by one workload.

Three outcomes, and only one of them is new:

| the packet | what happens |
|---|---|
| already carries a sandbox address | untouched — L0's rules already vouch for it |
| owned by a sandbox, sourced from the gateway | stamped with that sandbox's address |
| owned by the node itself (the agent proxying an Ingress to a remote backend) | untouched — it *is* the node, and impersonates nothing |
| owner cannot be determined | dropped, and counted |

The live lookup matches the complete protocol, local address/port and peer address/port.
A wildcard UDP socket may match an unconnected datagram, but a same-port socket on another
replica cannot supply its identity. A cached hit verifies the kernel socket handle and UID.
Port-only sweep history is not used for packet attribution.

When the socket has closed, pf state can identify the exact flow through its creating rule's
`fleetid-<uid>` label. Only states created after the latest successful ruleset load qualify:
older states retain indices from retired rules, which could now name another sandbox. Since
pf reports age in whole seconds, the ambiguous first second after a reload is excluded from
this fallback. A live socket still works during that window; an unidentifiable datagram is
dropped. Misses are briefly cached to keep bursts from triggering a full scan per packet.

Before the tunnel can attribute an unpinned source, pf must admit it. Per-UID gateway-source
rules check `allow_to`, reject local destinations and the overlay transport port, then admit
TCP/UDP to permitted remote destinations. The ordinary anti-spoof block still rejects a
neighbour's source address. The tunnel stamps the sender's IP and records the reverse tuple;
replies recover the original gateway destination so the kernel can deliver them to the TCP
or UDP socket. Both directions patch checksums incrementally. Return mappings and fragment
caches are bounded; idle UDP and closing TCP flows expire after 60 seconds, other TCP flows
after 24 hours.

Known node-owned traffic keeps its gateway address. Traffic whose owner cannot be established
is dropped by default. `FLEET_OVERLAY_ATTRIBUTION=best-effort` forwards those packets
anonymously, and `off` disables attribution.

### Reaching a **co-located** sandbox, when the source address is wrong

Everything above fixes the source of traffic that crosses the tunnel. Intra-node traffic never
goes near it — a destination in the node's own `/24` is delivered locally — so nothing corrects
the source there, and the interposer is the only thing that would have.

What the kernel picks in that case is worse than an arbitrary address. Measured, uid 21003
(address `100.64.0.3`) connecting to a co-located `100.64.0.2`:

```
no pf rules:   connected, kernel chose source 100.64.0.2   <- the DESTINATION's address
anti-spoof on: timed out, drop counter 0 -> 5
```

pf is right to drop it. A packet from sandbox A carrying sandbox B's address, arriving at B,
is an impersonation — every `NetworkPolicy` rule matches on source, so admitting it would hand
A whatever B is permitted. The rule is doing its job; there is simply nothing left to give the
packet a correct source.

**So stop treating the address as the identity.** An address is only a *carrier*, and
intra-node the identity itself is already available: pf matches `user` on the way out, and a
uid is the one thing a workload cannot change. The decision is therefore made at the sender,
and the kernel's choice of source is allowed to stand — see `intra_node_rules` below.

**And it is not silent.** Each sandbox's anti-spoof rule carries a label
(`fleet-antispoof-<uid>`), and the agent reports a rise in its drop counter, naming the
sandbox and its address — so the symptom is a line in the log rather than a workload that
hangs for no visible reason.

**Why the obvious fixes are not fixes**, recorded so they are not re-attempted:

- *Let the packet through when the source equals the destination.* This is the only shape the
  kernel actually produces, so it looks safe. It is not: it would let sandbox A reach B while
  appearing to **be** B, and any policy that admits an App's own address — a clustered app
  naming itself — would then admit A. Blocking self-addressed traffic at the receiver instead
  would break a workload legitimately connecting to itself, which is indistinguishable.
- *Have pf rewrite the source.* Source translation cannot be keyed on identity: `nat ... user`,
  `pass out ... nat-to` and `binat ... user` are all rejected by macOS's parser, and
  `nat ... tagged` never matches because NAT runs before the outbound filter.
- *Give each sandbox a private name→address map, so it aims at a per-sandbox view address that
  pf `nat` can key on.* This would be the best answer — entirely in-kernel, agent nowhere near
  the data path, and it would fix same-node and cross-node with one mechanism. `/etc/hosts` is
  read in-process and beats live DNS, so a chroot would deliver it. **It cannot be built:** a
  chroot cannot run a dynamically linked binary. The dyld shared cache is the only copy of
  libSystem, and the kernel refuses to map a *copy* of it — `syscall to map cache into shared
  region failed` — because the shared region is machine-global. Mapping the same file would
  work but needs a hardlink or bind mount across volumes, and macOS offers neither.
- *Route the node's own `/24` through the tunnel so the agent attributes it like cross-node.*
  Possible, and worse than it sounds: making those addresses non-local gets the packets to the
  agent but breaks the **return** path, since the reply is addressed to a source the agent
  invented and which is no longer local either. That means stateful, bidirectional NAT in the
  agent — connection tracking, timeouts, port handling — where cross-node needs only a
  stateless stamp. Not the plan.

**What is done instead: decide at the source.**

The address is only a *carrier* for identity. Intra-node, pf already has the identity itself —
`user` matches outbound, and a uid is the one thing a workload cannot change. So policy for
co-located traffic is enforced where the sender is, and the kernel's choice of source address
is simply allowed to stand:

```
block drop out quick inet from any to <target> user <uid>   # denied pairs, first
pass  out quick inet from <target> to <target>              # the source the kernel picks
block drop out quick inet from ! <ip> to <overlay> user <uid>   # anti-spoof, unchanged
pass  in  quick inet from <target> to <target>              # so the inbound deny doesn't eat it
```

Ordering is the design. Measured, all three cases behave:

| | |
|---|---|
| an allowed pair | **reaches** — the gap closes |
| a denied pair | blocked, by uid, at the source |
| a sandbox binding a *neighbour's* address | blocked; the anti-spoof counter still rises |

No NAT, nothing in the data path, entirely in-kernel, and built only from mechanisms already
relied on. Two things it costs, and both are real:

- **The receiving workload sees its own address as the peer**, not the sender's. Identity is
  enforced, not conveyed — fine for policy, wrong for an application that authenticates by
  peer address.
- **The outbound mirroring must be complete.** `pass in from <target> to <target>` admits
  co-located traffic on the strength of it having been vetted on the way out, so a policy that
  is not mirrored outbound is a policy that is not enforced intra-node. That is the part to
  get right.

> code: `fleet-agent::flowattr` · `fleet-agent::ipedit` · `fleet-agent::overlay::egress_action`

The tunnel MTU is set to **1400**, below the underlay's. A fresh `utun` defaults to 1500, so
a full-size packet plus 28 bytes of IPv4/UDP encapsulation would exceed a typical link and
fragment every time; the spare bytes also leave room for an underlay that is itself
tunnelled, and for per-datagram overhead if the overlay ever authenticates its traffic.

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
targeted app is default-deny for new connections; only its `allow_from` apps get through.

Both directions, both protocols:

| Field | Effect |
|---|---|
| `allow_from` | only these Apps may open a connection **to** the target (TCP + UDP) |
| `allow_to` | the target may only open connections **to** these Apps, *within the cluster* |

Egress is scoped to the overlay range on purpose: what a sandbox may reach *off*-cluster is
a `dsbx` question (`allow_network` / `network_ports`), and scoping it this way is also what
stops an egress policy from quietly severing image pulls or an external database.

> **A policy governs the network, not every channel.** Two sandboxes handed the same
> writable path can talk through it — measured, over a unix socket in a shared directory,
> which no pf rule sees. Every sandbox is granted write on the shared asset cache, so this
> needs no operator opt-in. Banning unix sockets there would be theatre: the same pair can
> pass bytes through an ordinary file, and sharing that directory is the point of it.
>
> Scope it correctly and it stays small: this is **cooperating** workloads choosing to talk,
> not one intercepting or impersonating another — an unwilling victim is unaffected, which
> is why it is not in the L0 threat model above. The lever is the mount, not the socket: do
> not hand a shared writable path to workloads that must not communicate.

Established traffic is never matched — pf consults its state table before the ruleset, and
every `pass` creates state. That is also why an egress-only policy opens its target inbound
*statefully*: without it the target's own replies would be caught by its egress deny, and an
App that merely restricted who it calls would stop answering anyone.

The rules match on the packet's **source address**, which is why the two things that make
that address trustworthy live where they do: the interposer pins a sandbox's outbound source
to its own IP (L0), and the overlay refuses a datagram whose source doesn't belong to the
peer it arrived from (L1). Without either, an allow-rule matches an address nobody had to
earn.

The addresses themselves come from each App's `status.addresses` — every replica's overlay
IP, injected on read from the heartbeats — **not** from Service endpoints. Endpoints are the
obvious source and the wrong one: they exist only for Apps that publish `ports`, and they are
gated on readiness, so a policy built on them would silently cover nothing for a portless App
and would lapse for a source App whose replicas briefly went unready. A firewall rule that
stops applying when a health check blinks is worse than no rule.

Two policies naming the same App **combine** — each grants, and the deny covers whatever no
policy granted. (Rules are emitted `quick`, so without merging the first policy's deny would
sit above the second's grants and the second would silently do nothing.)

**An `Ingress` grants access to the port it publishes.** A gateway proxies from the
*agent's* process, so its connections carry the node's address and match no `allow_from`
entry — without this an App would be unreachable through its own Ingress, silently, the
moment a policy was added.

The grant is the **port**, not the gateway. Naming the gateway would mean pinning down which
source address it uses, which differs between a local replica, a peer's, and a node with no
overlay; the port is exactly what the `Ingress` declared. It costs nothing in reach either —
that port is already open to anyone who can reach any node's ingress listener, so admitting
an in-cluster peer to it grants strictly less than an outside client already has. Every other
port of the App stays behind the deny.

> code: `fleet-agent::netpolicy`

## L4 · Ingress

For outside → app traffic, an `Ingress` maps an external host/port to a Service. Each node
runs a small gateway that **prefers its own node's replicas**, round-robining across them; an
external DNS or L4 load-balancer spreads clients across the nodes' gateways. So north-south
normally needs no overlay: the client already reached this machine, and forwarding to a peer
only to have the reply come back would be a wasted encapsulated round trip.

A gateway on a node hosting *none* of the App's replicas falls back to a peer's, rather than
refusing — that is what lets the load balancer treat every node's ingress port as equivalent
instead of having to know where the replicas are.

> code: `fleet-agent::ingress`

## Encryption

The overlay is a **plain UDP tunnel with no encryption** — the target is a trusted
data-center network.

The reason is the threat model, *not* the cost. Measured on an Apple-silicon core with
1400-byte packets, ChaCha20-Poly1305 seals at ~5.7 Gbit/s (~507K packets/s), which is about
what a single UDP `send` costs; the forwarder already spends two syscalls per packet, so
authenticating or encrypting it is roughly a 1.3–1.5× tax rather than the order of magnitude
"userspace crypto on macOS" suggests. (AES-GCM measures far slower here — ~1.6 Gbit/s —
because the vendored pure-Rust implementation doesn't reach the hardware AES instructions,
which is an argument for ChaCha20-Poly1305, the same choice WireGuard makes.)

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
- **Cross-node traffic silently disappearing, `overlay: egress packet with no identifiable
  sender` in the log** — a workload is sending datagrams from sockets it closes immediately,
  which cannot be attributed to a sandbox and are dropped by default (L1, "Traffic that
  leaves without an address"). `fleet-agent`'s `unattributed` counter is the confirmation;
  `FLEET_OVERLAY_ATTRIBUTION=best-effort` forwards them anonymously instead.
- **An App that never becomes reachable, with `bind ... Operation not permitted` in its
  output** — its entrypoint is a binary macOS strips the injection from, so it never received
  a listening socket. Set `listen_mode: self` on the App (L0, "`listen_mode: self`").
- **An App that reaches other nodes fine but times out talking to something on its own node**
  — check whether a `NetworkPolicy` forbids the pair: co-located traffic is decided by uid at
  the sender (L1, "Reaching a co-located sandbox"), so a denial appears as a timeout at the
  sender rather than a refusal at the target. `pfctl -sr | grep 'to <target ip> user'` shows
  which uids are denied.
- **A replica listening on a port in the 20000s rather than the one it published** — that is
  `listen_mode: self` working; pf redirects the published port to it, and
  `FLEET_PORT_<published>` in its environment names it.

## Life of a packet

Two Redis replicas, one on node 1 talking to one on node 7:

1. The client resolves `redis.fleet` → a list of replica IPs and picks `100.64.7.9`.
2. It connects to `100.64.7.9:6379` — the **standard** Redis port, on the peer's own IP.
3. The packet leaves node 1's utun (destination is a remote `/24`). If it carries the
   sender's own address it is forwarded as-is; if it left anonymously — the sender had no
   interposer, so the kernel used the gateway address — the overlay identifies the owning
   sandbox and writes its address on.
4. It is UDP-wrapped and sent to node 7.
5. `pf` on node 7 checks the `NetworkPolicy` (source app allowed?) — which is why step 3
   matters, since the rule matches on exactly that source address — and node 7's utun
   delivers the packet to the replica's socket.
6. Had both replicas been on the *same* node, steps 3–5 collapse into a plain local
   connection — the overlay is never involved, and so neither is the identification in
   step 3. Co-located traffic is policed by pf on the sending side instead, where the uid is
   available directly.

### Upgrading root-owned storage

Root container records and bundles live in `/var/db/dsbx/containers`; discovery also reads the
legacy image-store sibling `containers` directory. Running instances retain their paths.
A restart moves a stopped legacy bundle and publishes its new record atomically; an interrupted
move is recoverable, and conflicting directories are never overwritten.

The root agent defaults volume data to `/var/db/fleet/volumes`, where per-sandbox UIDs can
traverse its parents. Unprivileged agents keep `$HOME/.fleet/volumes`; `FLEET_VOLUME_ROOT`
remains an explicit override. Legacy volume paths trigger the normal controller-authorized
rollout, and their data moves only after the replica stops. Managed data is recursively handed
to its UID before startup, without following symlinks. Host paths retain operator ownership.
