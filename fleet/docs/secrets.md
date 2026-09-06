<!-- SPDX-License-Identifier: MIT -->

# Config & Secret

Two ways to hand a workload data it shouldn't have baked into its image. `Config` is
plaintext the cluster stores and serves like any other object. `Secret` is **encrypted so
that the control plane cannot read it** — only the nodes that run the workload, and the
operator devices you enroll, ever see the value.

Both arrive the same way: as a **file in a volume**, so nothing new appears in the mount
model, the sandbox profile, or the GC.

```yaml
volumes:
  - name: settings
    source: { config: { name: web-settings } }
  - name: creds
    source: { secret: { name: db-creds } }
```

## Threat model — what this does and does not protect

Stated up front, because "encrypted" invites assumptions.

**Protects against:** a stolen control-plane disk, a leaked Raft snapshot, a backup that
ends up somewhere it shouldn't, and any operator or client with API access — including
cluster admins, who can *write* a secret but never *read* one back.

**Does not protect against:** a compromised node that runs the workload (it must have the
plaintext to serve it), or a compromised control plane. The control plane cannot read a
secret *directly* — it holds no key that opens one — but it decides placement and drives
re-wrapping, so it can always reach one. That floor is irreducible: whoever decides where
workloads run can route a secret to a node it controls.

What the design buys is that **every such route leaves a durable object behind**, rather
than being a silent read:

| Route | Artifact it must create |
|---|---|
| Schedule a workload that mounts the secret | an App, a placement, Events |
| Enrol itself as a trustee | a `Trustee` object |
| Have a holder re-wrap for a key it controls | a `Node` or `Trustee` publishing that key |

That last row is checked, not assumed: a node **refuses to re-wrap for a public key no
`Node.status.secrets_key` or `Trustee.spec.public_key` has published**, and a client
**refuses to seal** for a recipient that resolves to no such published key. Without the
first, `/rewrap` is a decryption oracle — supply any public key, receive the data key
wrapped to it, and decrypt the ciphertext the control plane already stores. Without the
second, the control plane names one extra recipient at creation and reads every secret
made afterwards.

**How far that actually goes against a compromised control plane — precisely.** Neither
check gives a node or a client an independent view of cluster state: both look the key up
*through the control plane*. So a CP that is willing to lie in a response, rather than
write an object, defeats them:

* On `/rewrap` the CP knows exactly which query to lie to — the agent's verification GET
  follows the CP's own call — so it can fabricate a `Node` for that one lookup and leave
  nothing behind. Against a hostile CP this check is not a barrier.
* At seal time the CP must answer `GET /api/v1/nodes` and `/api/v1/trustees`, the same
  requests an operator's `fleet get nodes` makes, and it cannot reliably tell the two
  apart. Lying consistently means the fake key is visible to anyone who looks; lying
  selectively means guessing. That is a real cost, but it is *detection pressure*, not
  enforcement.

What both checks do stop outright is anyone who is **not** the control plane reaching these
paths, and control-plane **bugs** that would hand out a wrap for an arbitrary key. Closing
the remaining gap needs something a node can verify without asking the CP — signed objects,
or a quorum read — which this design does not have. The floor stated above is unchanged:
whoever decides where workloads run can route a secret to a node it controls.

**Plaintext still reaches the node's disk.** macOS has no tmpfs and the workload wants a
file. The agent writes it 0600, owned by the sandbox's uid, and removes it when the replica
stops — but while the App runs, it is on disk. The Secure Enclave protects the *key*, never
the delivered file.

## Object model

Three new kinds, all namespaced except `Trustee` (cluster-scoped, like `Node`):

| Kind | Holds | Readable back? |
|---|---|---|
| `Config` | plaintext key/value data | yes |
| `Secret` | ciphertext + per-recipient wrapped keys | **never** — `GET` returns metadata only |
| `Trustee` | an operator device's public key | yes (it's public) |

`Secret.status` carries the **holder set** (which nodes currently hold a wrapped key).
Readers are *not* stored — they are derived from placement, so there is only one source of
truth about who may read.

Two admission rules follow from "write-only" and are easy to lose in a refactor:

- **A redacted spec cannot be re-applied.** `fleet get secret -o yaml | fleet apply -f -`
  sends back a spec with no data; that is an *error*, never a silent wipe. The key names a
  read returns live in `status`, not `spec`, so a redacted object does not even look
  re-appliable.
- **Values must arrive sealed.** An empty `ciphertext` is refused, so a plaintext value
  cannot reach the Raft log by mistake.

## How a Secret is encrypted

Standard envelope encryption. Per secret:

- The value is encrypted **once** with a random data key (`DEK`, AES-256-GCM).
- The `DEK` is wrapped **separately for each recipient** via ECDH against that recipient's
  P-256 public key, then HKDF and AES-KW.

```
Secret "db-creds"
  ciphertext = AES-GCM(value, DEK)
  recipients = [ { id, eph_pub, wrapped_dek }, … ]
```

The control plane stores both and can unwrap neither: completing an ECDH needs a private
key that exists only inside a node's or a trustee's Secure Enclave.

Node identity keys are already P-256 (rcgen's default) and the Enclave does P-256 ECDH, so
this fits the existing PKI without changing it. The node's **secrets key is separate from
its TLS key and must not rotate with it** — certs auto-renew every 90 days, and if the
secrets key rode along, every renewal would silently invalidate every wrapped key in the
cluster.

### Where the private key lives

CryptoKit's Secure Enclave keys are **not** keychain items. Generation returns an opaque
`dataRepresentation` blob (284 bytes) that the node stores at
`/var/lib/fleet/node.secrets.key` (0600); the real key never leaves the SEP and the blob is
useless on any other machine. Reloading it costs 0.19 ms, and it needs no keychain access,
so a root launchd daemon can use it — verified as root.

**It sits under the fleet root with the PKI and the tokens, and that is fine.** The blob is
not backup-sensitive: it is an opaque handle, not a key, so a backup containing it decrypts
nothing without the physical machine whose SEP holds the private half. Restore one onto
different hardware and the blob simply will not load — the agent mints a new key, publishes
the new public half, and the re-wrap flow refills it.

What protects it is the location, not separation from the backup set: `/var/lib` is outside
the `/etc` carve-out a sandbox profile must grant for name resolution and TLS, so it is out
of reach of sandboxed workloads. The file is 0600 inside a 0700 root.

### Why `fleet-sekeyd` exists (and is not Rust)

The Enclave work runs in a **separate Swift binary**, `fleet-sekeyd`, which the agent
starts once and keeps alive over a pipe. That is not a stylistic choice — a persistent
Enclave key is unreachable any other way. Measured on macOS 26 / M4 Pro:

| Path | Result |
|---|---|
| **CryptoKit SE key + `dataRepresentation`** | **works, no keychain, verified as root** |
| Security.framework SE key, non-permanent | cannot be persisted — `SecKeyCopyExternalRepresentation` returns *"export not implemented"* |
| Security.framework SE key + keychain | `errSecMissingEntitlement` (-34018) |
| Ad-hoc code signature + `keychain-access-groups` | process **SIGKILLed** by the kernel; it is a restricted entitlement |

**Reimplementing CryptoKit in Rust was considered and rejected.** `dyld_info -imports`
shows CryptoKit never calls `SecKeyCreateRandomKey`: it reaches the SEP through
**CryptoTokenKit** — `TKClientToken`, `TKClientTokenSession`,
`TKClientTokenParameterForceSystemSession` (that last is how it works with no user session,
i.e. in a daemon). Those are Objective-C and therefore callable from Rust, but none appear
in CryptoTokenKit's public headers: they are **private SPI**. A security boundary on
unversioned SPI is worse than a separate binary, and the neighbouring public API fails
dangerously — `SecKeyCreateWithData` with `tokenID=SecureEnclave` returns **success with a
different key** rather than importing the blob it was handed (verified twice: public keys
and ECDH outputs both differ).

So `fleet` itself stays pure Rust and the Swift lives in its own artifact, on the same
`fork+exec` pattern the agent already uses for `dsbx`. `make build` / `make release` invoke
`swiftc`, and skip with a note if it is absent — a node without the helper runs everything
else and simply cannot hold or receive Secrets.

**It must stay a persistent co-process.** Spawning per operation doubles the cost:

| | |
|---|---|
| In-process (Swift linked) | 4.4 ms/op · 228 ops/s |
| **Persistent helper over a pipe** | **4.55 ms/op · 220 ops/s** (~3% overhead) |
| Cold `fork+exec` per operation | 8.99 ms/op · 111 ops/s |

Key material travels on the pipe, never in argv, so it cannot appear in `ps`. The protocol
is one line per request and one per reply (`gen` / `pub` / `ecdh`), so a desynchronised
caller fails loudly rather than reading someone else's answer. If the helper dies the agent
restarts it once and retries.

## Using it

```sh
# 1. Enroll at least two operator devices, in different places, BEFORE creating any
#    Secret — afterwards enrolment fails closed (see "Only an existing trustee may enroll
#    another"). Each generates its own Enclave key locally and publishes only the public
#    half; enrolling re-wraps every existing Secret for it (~4.4ms per secret).
fleet trustee enroll laptop-a --description "primary; office safe"
fleet trustee enroll laptop-b --description "spare; offsite"

# 2. Create a Secret. Values are sealed on THIS machine; the control plane only ever
#    receives ciphertext plus per-recipient wrapped keys.
fleet secret create db-creds --from-literal password=hunter2
fleet secret create tls --from-file cert.pem=./cert.pem --from-file key.pem=./key.pem

# 3. Mount it. Read-only, one file per key, decrypted on the node.
#    volumes: [{ name: creds, source: { secret: { name: db-creds } } }]

fleet get secrets                 # names + keys; the VALUES can never be read back
fleet snapshot -o cluster.json    # cluster-admin only
```

`--from-literal` puts the value in your shell history — prefer `--from-file` for anything
real. Values are **bytes**, not text: a DER certificate or a raw key works as well as PEM.

## Recipients: nodes and trustees

A recipient is just an id and a public key. Two kinds, differing only in *which* secrets
they hold:

- **Node** — holds a secret if it runs a replica that mounts it (a *reader*), or if the
  replication controller seeded it there (a *holder*). Holders exist so a reader can always
  be served without an operator present.
- **Trustee** — an enrolled operator device (your laptop). Holds **every** secret, which is
  what makes it a recovery path. Never joins the cluster, never runs workloads, never
  appears in `fleet get nodes`.

## Creating a secret

The writing client is not necessarily a trustee, so **the control plane chooses the
recipients** — but the client does not wrap for them on trust:

1. Client asks the CP for the recipient set for this secret.
2. CP returns `{id, public_key}` pairs — every trustee, plus `R` nodes it picked.
3. Client checks that set against the published directories, **both directions**:
   every enrolled trustee must be present with the key it published, and every recipient
   must resolve to a `Node.status.secrets_key` or `Trustee.spec.public_key` carrying that
   exact key. Anything else refuses to seal.
4. Client generates the `DEK`, encrypts the value once, wraps for each key, uploads.

Step 3 is the create-time half of the same rule `/rewrap` enforces (the table above): a
control plane that wants a wrap for a key of its own must first publish that key as some
node's or trustee's, where an operator can find it. Without it, the CP could name one extra
recipient and read every secret created afterwards, leaving nothing behind — the silent
read the whole design is built to rule out. It does not stop a compromised CP; it denies it
the *quiet* version.

This is why a namespace-scoped token may **read** `/api/v1/nodes` and `/api/v1/trustees`
(and only read, and only those collections): they are public key directories, and without
them a tenant could not verify a recipient set, hence could not create a Secret in its own
namespace at all. It has to be those very collections rather than a purpose-built endpoint
— the check is worth something only because it reads the same objects an operator audits
with `fleet get nodes` and `fleet trustee list`.

The secret is born with live node holders, so no trustee need be online.

## Delivering a secret at runtime

An App mounting `db-creds` is scheduled to a node:

1. Agent sees the replica needs the secret and `GET`s it over mTLS. The CP authorizes on
   **placement** — is this node running a replica that mounts it? — and refuses otherwise.
2. Agent receives the ciphertext plus its own recipient entry (`eph_pub`, `wrapped_dek`).
3. Agent hands `eph_pub` to the SEP: `ECDH(node_private_key, eph_pub)` → shared secret.
   **4.4 ms.** The private key never leaves the Enclave.
4. HKDF → key-encryption key → unwrap → the `DEK`.
5. `AES-GCM-decrypt(ciphertext, DEK)` → the plaintext.
6. Agent writes it 0600 into the replica's volume dir, owned by the sandbox uid; dsbx
   grants that dir `--allow-ro`.

The agent then caches the delivered envelope at
`$FLEET_VOLUME_ROOT/.secret-cache/<ns>~<name>.json` (0600). What is cached is the **sealed**
form — exactly what came over the wire, useless without this machine's Enclave key — never
the plaintext. The directory carries no volume marker, so the volume GC never touches it.

On restart the agent reloads its Enclave key and repeats steps 3–6 **with no control-plane
round-trip**, so an agent
reboot restores its workloads' secrets even while the control plane is unreachable.

## Re-wrap: how a new node gets an existing secret

Nothing in the cluster can decrypt, so a *current holder* does the work:

1. CP picks a healthy holder and sends it two opaque blobs: that holder's own wrapped key,
   and the target's public key.
2. The holder unwraps in its Enclave and re-wraps the same `DEK` for the target.
3. CP stores the new recipient entry.

The CP relays bytes it cannot read at both ends. This is what makes node joins,
reschedules, and replication automatic — no operator, no laptop.

**The holder verifies the target itself.** Before re-wrapping, it looks up `target_id` in
the store and requires `target_pub` to be exactly the key that recipient published — a real
node's *name* paired with someone else's key is refused, as is a key nothing published. A
node that cannot reach the store to check refuses rather than guessing. This is what stops
the endpoint being a decryption oracle (see the threat model).

**A holder is not a reader.** The two capabilities live on different endpoints with
different authorization:

| Endpoint | Returns | Gated on |
|---|---|---|
| `GET …/secrets/{ns}/{name}` | ciphertext + caller's wrapped key | caller runs a replica that mounts it |
| `POST …/secrets/{ns}/{name}/rewrap` | **only** a new recipient entry | caller is a current holder |

A seeded holder calls only the second and therefore never receives the content. This is a
testable invariant and should be pinned by a test asserting the rewrap response carries no
ciphertext — precisely the sort of thing a later refactor merges "for convenience."

What this cannot do cryptographically: a holder necessarily has the `DEK`, because
re-wrapping *is* unwrapping and re-wrapping. Avoiding that needs proxy re-encryption, which
is not worth the complexity. The guarantee is that a holder never receives the ciphertext,
not that it mathematically could not decrypt one.

## Keeping holders alive

A leader-gated controller maintains **R live holders** per secret — default 5, tunable with
`$FLEET_SECRET_HOLDERS`. A holder's node goes away, the count drops, the controller picks a
new node and asks a survivor to re-wrap.

Holders are far cheaper than storage replicas — ~100 bytes in Raft and one 4.4 ms re-wrap,
with no data movement — so R is set higher than storage intuition suggests.

**Re-wrap work is spread deliberately.** Each secret starts from its own stable offset into
the candidate list, and each new holder is sourced from a different existing one. The SEP is
a single serialized coprocessor (~228 ops/s per machine; threading does not help), so
repeatedly asking the same node would make it the whole cluster's bottleneck.

**A cluster smaller than R is normal, not an error.** With 3 nodes and the default R=5,
every secret is wrapped for all 3 and the controller then has nothing to do — it does not
error, does not retry, and does not rewrite the object (which would be Raft churn on every
tick for nothing). The effective floor is `min(R, eligible nodes)`. If you alert on holder
count, alert on `< 2` or on a *drop*, not on `< R`, or a small cluster will look
permanently degraded.

On a **single-node** cluster the consequence is worth knowing: every secret has exactly one
holder, so `fleet drain` on that node refuses (it would be the last live copy). That is
correct — draining it really would leave the secret recoverable only from a trustee — but
it means a one-node cluster cannot be drained while secrets exist without `--force`.

**Each per-target re-wrap is all-or-nothing.** Every key of a secret must be wrapped for the
same recipients, because the holder set is read from a single key — committing a partial
re-wrap would advertise a holder able to open only *some* keys, so the node would be
delivered a secret it cannot fully decrypt while the controller counted redundancy that did
not exist.

Losing a holder means **permanently destroying a machine**, not any transient failure: the
Enclave blob and the wrap cache are on the node's disk, so reboots, OS updates, agent
crashes and whole-cluster power loss all preserve holders.

Two things the controller alone doesn't cover:

- **Correlated failure.** Random selection can put every holder behind one breaker. Spread
  on a topology label where one exists; without one, random is an acceptable start and the
  weakest link in the chain.
- **Bulk decommission.** The realistic way to lose every holder is an operator draining
  several machines faster than the controller re-seeds. `fleet drain` **refuses** when it
  would take a secret below its floor, naming the secrets, with `--force` to override —
  the way a rollout respects `max_unavailable`.

Holder counts per secret are exposed for `/metrics`; alert at 1.

## Trustees

Enrolled from the device itself: generate a Secure Enclave keypair locally, publish only
the public half. The private key never leaves that Mac.

Because a trustee holds every secret, **enrolling one re-wraps every secret** — 40,000
secrets is ~3 minutes of serialized Enclave work. Fine for a rare, human-initiated
operation, but it must show progress.

**Only an existing trustee may enroll another** — never node-assisted. Trustees receive
*every* secret, so if nodes could enroll them, a compromised control plane could mint
itself a "trustee" and have nodes quietly re-wrap everything to it, with no workload
scheduled and nothing to notice. Requiring an existing trustee's Enclave means adding a
recovery-capable party always takes a human with a physical device.

**Enroll every device you intend to trust before you create your first Secret.** While no
Secret exists an enrolment re-wraps nothing and therefore grants nothing, so any number of
devices can be enrolled. Once Secrets exist, `fleet trustee enroll` refuses: completing it
would mean a *node* re-wrapping every existing Secret for a party no operator device
vouched for, which is exactly the control-plane-mints-itself-a-trustee attack above.

**Not yet implemented: enrolling a trustee after Secrets exist.** The trustee-assisted path
that would replace the node-assisted one needs an existing trustee's Enclave to do the
unwrap, and that lives on an operator's laptop rather than in the cluster — so it cannot be
a control-plane operation. Until it lands, adding a device later, and **re-keying** a lost
one under the same name, both fail closed. (A name match is not a device match; treating it
as one would be the same hole with extra steps.)

A refusal here is a missing feature. The alternative is a control plane able to grant
itself recovery access to every secret, which is the thing this design exists to prevent.

## Snapshot and restore

A backup is **the Raft snapshot plus `/var/lib/fleet`** (CA, its key, and the minted tokens —
these are on the control plane's filesystem, never in the store). Without the CA, restored
node certificates don't validate and nothing can authenticate; that is true today,
independent of secrets.

| Rebuilding | Need CA + tokens? | Need a trustee? |
|---|---|---|
| Control planes only, nodes survive | **yes** — existing node certs are signed by it | no |
| Control planes *and* nodes | no — a fresh bootstrap mints new ones | **yes** |

**Nodes survive:** secrets need no handling at all. Nodes keep their Enclave keys and their
cached wraps, so everything decrypts against brand-new control planes. Control-plane
identity was never part of the secret.

**Everything rebuilt:** the wrapped keys in the snapshot are addressed to Enclave keys that
no longer exist. A trustee unwraps each secret on your laptop and re-wraps for the new
nodes. Without a trustee the ciphertext is permanently unreadable.

The snapshot and your trustee devices are therefore two independent factors — keep it that
way. A snapshot alone is inert.

`fleet snapshot -o FILE` and `fleet restore -f FILE` do this. The export is **server-side**
(`GET /api/v1/snapshot`, cluster-admin only) rather than a client loop over the kinds,
because the normal read path redacts Secrets — a client-driven backup would silently omit
the very thing a restore depends on. It exports **logical objects**, not Raft internals, so
node ids and addresses never enter the picture and a restore onto different hardware works
by construction. Restore is re-runnable: objects that already exist are skipped.

The scale test exercises this for real (`phase 5`): snapshot a running cluster, destroy
every control-plane member, stand up a fresh one on different ports and directories,
restore, and assert every kind came back, the agents re-register, and the scheduler resumes.
It checks the restored objects **field by field**, against a corpus holding one object of
every kind — a per-kind count is satisfied by any object of the right kind, so it cannot see
a spec that came back mutated.

### Migrating to a different cluster

Rebuilding is not the only reason to move data. To move resources onto a **separate cluster
that is already running with its own nodes**, use `fleet restore --migrate`. It skips the
snapshot's `Node` objects: those describe machines that did not come along, and restored into
a live cluster they never heartbeat, so they sit NotReady beside the real nodes forever —
nothing reaps them. Apps need no such handling, because the scheduler drops placements naming
nodes it does not have and re-places on its own.

Nothing else about identity moves, and nothing needs to: the target's nodes joined it
normally and hold certificates from its own CA. The CA/token continuity above is about
lifting the *same* machines onto a new control plane, which is a different operation.

`phase 6` of the scale test is this migration, run in the opposite order from the recovery
drill: the source stays up, the target is verified object-for-object, and only then is the
source retired — and the source is checked to be unchanged by the whole thing.

**Secrets are the limit here.** They migrate as objects, sealed, but a target on new hardware
has different Enclave keys, so every wrap addresses a node that isn't there. The holder
controller finds no live holder and stops; the ciphertext is intact and unreadable. Recovering
it needs a trustee to reseed — see below.

### Reseeding secrets onto new nodes

```sh
fleet trustee reseed laptop-a          # on the device enrolled as that trustee
```

The deadlock this breaks: a re-wrap normally goes node → node, driven by the control plane
asking a current holder (`holder.rs`). On new hardware there is no current holder to ask, and
the control plane holds no key of its own — by design. A trustee is the only party left,
because its private key is on an operator device rather than on a machine that is gone.

So the re-wrap runs **client-side**: `reseed` reads the sealed form, unwraps each data key in
this device's Secure Enclave, wraps it for each target node's published `secrets_key`, and
writes the result back. The control plane relays opaque blobs in both directions and learns
nothing, exactly as in the node-to-node path. Two details follow from that:

* It reads the sealed form from `/api/v1/snapshot`, not a `GET` — the normal read path
  redacts a Secret's spec, so a `GET` returns no wraps to re-wrap from.
* A target is only ever a `node:<name>` carrying the key that Node published. Wrapping for an
  arbitrary key would make the command the decryption oracle the agent's `/rewrap` refuses to
  be. The residual risk is the one described above: both the node list and its keys come from
  the control plane, so a CP willing to fabricate a `Node` is not stopped by a check that
  reads through it.

It wraps for `--holders` nodes (default 5) and lets the holder controller spread it from
there; re-running is safe, since a secret already reachable from a node is skipped. A secret
this device holds no openable wrap for is **reported and counted**, never silently passed
over — try another trustee, and if none can open it, it is unrecoverable onto these nodes.

**This only works if a trustee was enrolled before the migration.** That is the whole point of
enrolling two, in different places: the snapshot and the trustee devices are two independent
factors, and a snapshot alone is inert.

**Restore skips Trustees unless `--with-trustees`.** Restore is additive, so replaying a
snapshot into a LIVE cluster would add its trustees to yours — and every Secret created
afterwards is wrapped for every trustee. A snapshot from someone else would therefore grant
its author access to your future secrets, silently. Enrolling a recovery device stays a
deliberate act; the flag is for restoring your own snapshot into a rebuilt cluster.

**Treat a snapshot as sensitive.** It is inert without a node or trustee key, but it is
still every object in every namespace: guard it like a backup, and keep it apart from the
devices that can open it.

## Updates without restarts

Rotating a Config or Secret **must not restart the workload**. The agent rewrites the file
in place; a workload that needs live reload watches its own file.

This means content and version must be **deliberately excluded from
`SandboxSpec::config_hash`**, which is what drives replica recreation. Include them and
every rotation silently rolls every replica — the exact opposite of the requirement. Pin it
with a test.

## Config

The same mount and the same volume plumbing, without any of the crypto: plaintext in Raft,
readable back, no recipients, no holders, no Enclave. Worth building first — it exercises
the mount path, the uid handling, and the no-restart-on-update behaviour, so the Secret
work lands on a path already proven.

## Measured

On an M4 Pro, as root (the numbers the design is sensitive to):

| Operation | Cost |
|---|---|
| Secure Enclave ECDH | **4.4 ms** (~228 ops/s) |
| Same, 8 threads | 4.39 ms — **no parallelism; the SEP serializes** |
| SE keygen | 16–23 ms |
| SE key reload from stored blob | 0.19 ms |
| Software P-256 ECDH (reference) | 0.082 ms |

Consequences: node join costs **zero** Enclave work (nothing is placed yet); a node picking
up 100 secrets costs ~0.44 s spread across scheduling; enrolling a trustee against 40,000
secrets costs ~3 minutes. Because ~228 ops/s is a hard per-machine ceiling that threading
cannot raise, the control plane spreads re-wrap requests across holders rather than
repeatedly asking the same one.

## Known limits

Stated plainly, so none of these is discovered at an inconvenient moment.

- **A node with no `fleet-sekeyd` cannot hold or receive Secrets.** It runs everything else
  normally and logs why. Ship the helper to every node that should carry secrets.
- **Trustee enrolment is O(secrets)**, serialized through one Secure Enclave. Fine as a
  rare, human-initiated operation; it needs a progress indication, not a spinner.
- **Random holder placement ignores failure domains.** Every holder can land behind one
  breaker. Spread on a topology label if you have one.
- **The recipient endpoint discloses node names** to anyone who may write a Secret,
  including a namespace-scoped tenant that otherwise cannot list nodes. The recipient id is
  bound into the KDF, so it must be the real id — the disclosure is inherent to the scheme,
  and it is topology rather than secret material.
- **A compromised control plane can ask a holder to re-wrap repeatedly**, burning its SEP at
  4.4 ms a time. There is no rate limit; the CP is already trusted for placement.
