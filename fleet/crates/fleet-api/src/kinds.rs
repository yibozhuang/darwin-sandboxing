// SPDX-License-Identifier: MIT

//! Built-in resource kinds + the kind registry.
//!
//! Typed specs are conveniences that (de)serialize into an [`Object`](crate::Object)'s
//! free-form `spec`/`status`, so the store and apiserver never need to know about
//! them. The [`registry`] drives the discovery endpoint and tells the apiserver
//! which kinds are namespaced. New built-ins are added here; user-defined kinds
//! arrive at runtime via a `ResourceDefinition` (P5) and are served generically.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// What the apiserver + web UI need to know about a kind.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KindInfo {
    pub kind: String,
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    /// Namespaced kinds live under a namespace; cluster-scoped ones (Node,
    /// Namespace) use the empty namespace.
    pub namespaced: bool,
    /// Short plural for URLs/CLI (e.g. "apps").
    pub plural: String,
}

fn k(kind: &str, plural: &str, namespaced: bool) -> KindInfo {
    KindInfo {
        kind: kind.into(),
        api_version: "core/v1".into(),
        namespaced,
        plural: plural.into(),
    }
}

/// The compiled-in kinds.
fn builtins() -> Vec<KindInfo> {
    vec![
        k("Namespace", "namespaces", false),
        k("Node", "nodes", false),
        k("App", "apps", true),
        k("Service", "services", true),
        k("Network", "networks", true),
        k("NetworkPolicy", "networkpolicies", true),
        k("Ingress", "ingresses", true),
        k("Volume", "volumes", true),
        k("Config", "configs", true),
        k("Secret", "secrets", true),
        // Cluster-scoped, like Node: a trustee is an operator DEVICE, not a workload, and
        // it holds every Secret in every namespace — so it cannot belong to one.
        k("Trustee", "trustees", false),
        k("Event", "events", true),
        k("ResourceDefinition", "resourcedefinitions", false),
        // Per-node, single-use join tickets (see fleet_server::jointicket). Registered so
        // an operator can `fleet get jointickets` / delete a stale one; minting and
        // redemption go through their own bespoke endpoints, not generic create.
        k("JoinTicket", "jointickets", false),
    ]
}

/// Runtime-registered kinds (from ResourceDefinitions, or synced from the server).
fn custom() -> &'static std::sync::RwLock<Vec<KindInfo>> {
    static C: std::sync::OnceLock<std::sync::RwLock<Vec<KindInfo>>> = std::sync::OnceLock::new();
    C.get_or_init(|| std::sync::RwLock::new(Vec::new()))
}

/// Register a runtime kind (idempotent by plural). This is how a custom resource
/// becomes routable + discoverable without recompiling.
pub fn register(info: KindInfo) {
    let mut c = custom().write().unwrap();
    if !c.iter().any(|x| x.plural == info.plural)
        && !builtins().iter().any(|x| x.plural == info.plural)
    {
        c.push(info);
    }
}

/// All known kinds: built-ins + runtime-registered.
pub fn registry() -> Vec<KindInfo> {
    let mut v = builtins();
    v.extend(custom().read().unwrap().iter().cloned());
    v
}

/// Look up a kind by its case-insensitive plural or singular name.
pub fn resolve(name: &str) -> Option<KindInfo> {
    let n = name.to_ascii_lowercase();
    registry()
        .into_iter()
        .find(|k| k.plural == n || k.kind.to_ascii_lowercase() == n)
}

/// The spec of a ResourceDefinition — enough to route + scope a custom kind.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ResourceDefinitionSpec {
    pub kind: String,
    pub plural: String,
    #[serde(default)]
    pub namespaced: bool,
}

// ---- typed built-in specs (P0 subset; grow per phase) ----

/// Compute resource request/limit for a workload.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
pub struct Resources {
    /// Whole/fractional cores (e.g. 0.5, 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<f64>,
    /// Bytes (accepts "512Mi"/"1Gi" via a parser later; raw bytes for now).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gpu: bool,
}

/// An App: the unit of work. Its own Service by default (name in cluster DNS).
///
/// How a replica comes by the sockets it listens on.
///
/// Every replica is reachable at `<its address>:<the port it published>` either way; this is
/// about what happens underneath.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum ListenMode {
    /// The agent binds the published ports on the replica's own address and hands the
    /// sockets to it; the replica may not bind anything at all.
    ///
    /// The default, and the stronger of the two — a workload that never binds cannot bind a
    /// neighbour's address. It does require the bind interposer to reach the process.
    #[default]
    Handover,
    /// The replica binds for itself, on a private port the agent allocates for it and tells
    /// it about (`PORT`, `FLEET_PORT_<published>`); its published port is redirected there.
    /// It may bind that port and nothing else.
    ///
    /// For a workload the interposer cannot reach and which therefore cannot listen at all
    /// under `handover` — macOS strips `DYLD_INSERT_LIBRARIES` from the binaries it protects,
    /// and from everything they go on to run, so an App whose entrypoint is a system shell is
    /// in this position however it was built.
    ///
    /// The cost, worth knowing before choosing it: the profile can restrict which *port* the
    /// replica binds but not which *address*, so it binds the wildcard. pf confines that
    /// private port to the replica's own IPv4 address, including for local callers; IPv6
    /// access is blocked. The replica holds the port number against the whole machine, and the
    /// confinement is a firewall rule rather than something the kernel refuses outright the
    /// way it refuses a bind under `handover`. It cannot reach a neighbour's traffic: that is
    /// a different port, and not one it is allowed to bind.
    #[serde(rename = "self")]
    SelfBind,
}

impl ListenMode {
    pub fn is_default(&self) -> bool {
        *self == ListenMode::Handover
    }
}

/// Unknown keys are an ERROR: a mistyped field would otherwise be dropped in silence,
/// and the App would run without the setting its author believed they had asked for
/// (a missed `max_unavailable` costs a rollout budget; a missed volume setting can
/// cost data). Admission parses this type, so the author sees the bad key by name.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppSpec {
    pub image: String,
    #[serde(default = "one")]
    pub replicas: u32,
    #[serde(default, skip_serializing_if = "Resources::is_default")]
    pub resources: Resources,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    /// How this App's replicas come by their listening sockets. See [`ListenMode`]. Set it
    /// only for a workload that cannot receive the handover — the default is stronger.
    #[serde(default, skip_serializing_if = "ListenMode::is_default")]
    pub listen_mode: ListenMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    /// Node label selector; empty = schedule anywhere. Placement *strategy* is not an App
    /// concern — the control plane decides that holistically for the whole cluster (see
    /// the scheduler's `SchedulerConfig`); an App only constrains *where* it's eligible.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub placement: BTreeMap<String, String>,
    /// Where this App's replicas sit relative to **other Apps** — co-locate with them, or
    /// stay off the nodes they run on. Like `placement`, this constrains *eligibility*,
    /// not strategy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affinity: Option<AppAffinity>,
    /// Scheduling priority (default 0). When capacity is scarce, higher-priority Apps
    /// are placed first, so they claim scarce nodes before lower-priority ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
    /// Persistent volumes: stable per-replica host directories that survive restart +
    /// reschedule-to-the-same-node (node-local storage; a replica is sticky to its node).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<VolumeMount>,
    /// Readiness/liveness probe: the agent checks each replica, gates its Service
    /// endpoint on readiness, and restarts a replica that fails repeatedly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<Probe>,
    /// Rolling-update budget: how many of an App's replicas may be unavailable at once
    /// during a roll (default 1). Larger = faster rollout, less headroom. **Cluster-wide**
    /// — the control plane, not each node, decides which replicas may go down (see
    /// `AppStatus::rolling`), so the budget holds across nodes rather than per node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_unavailable: Option<u32>,
    /// Rolling-update headroom: how many **extra** replicas may run while a roll is in
    /// progress (default 0). With `max_surge: 1, max_unavailable: 0` the replacement is
    /// placed and ready *before* an outdated replica is taken down, so serving capacity
    /// never dips below `replicas` — at the cost of one replica's resources for the roll.
    ///
    /// Surge replicas are ordinary replicas at the indices just past `replicas`
    /// (`<app>-<replicas>` …), so they get an IP, a Service endpoint and a health probe
    /// like any other; the scheduler withdraws them once the roll finishes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_surge: Option<u32>,
    /// Canary: the **percentage of replicas allowed onto a new spec**, 0..=100 (default:
    /// all of them). A roll advances to `ceil(replicas × canary / 100)` replicas — the
    /// lowest indices — and then holds; `fleet rollout promote` opens the gate.
    ///
    /// This is a rate limit on *deliberate* rolls, not a version pin. A canaried App's
    /// remaining replicas keep the sandbox they already have, but a replica that dies and
    /// is restarted comes back on the current spec — the spec is the desired state, and
    /// nothing here stores the previous one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart: Option<String>,
}

impl AppSpec {
    /// How many replicas a roll may advance to right now: `ceil(replicas × canary / 100)`,
    /// or every replica when no canary is set. The eligible replicas are the **lowest
    /// indices** — a pure function of the spec, so the scheduler and every agent agree on
    /// the same set without coordinating.
    pub fn canary_limit(&self) -> u32 {
        match self.canary {
            None => self.replicas,
            Some(pct) if pct >= 100 => self.replicas,
            Some(pct) => {
                let n = (self.replicas as u64 * pct as u64).div_ceil(100);
                (n as u32).min(self.replicas)
            }
        }
    }

    /// Whether a canary is holding part of this App back (i.e. `canary` bites).
    pub fn canary_holds(&self) -> bool {
        self.canary_limit() < self.replicas
    }
}

/// Placement of an App's replicas relative to **other Apps** — the cross-App counterpart
/// of the scheduler's built-in same-App anti-affinity (which spreads one App's own
/// replicas and needs no declaration).
///
/// Names are resolved **in the App's own namespace**. A relationship can therefore only be
/// expressed toward something the author can already see, and two Apps that happen to share
/// a name in different namespaces never perturb each other's placement.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppAffinity {
    /// Co-locate: prefer nodes already running a replica of one of these Apps — a cache
    /// beside the workload that reads it, two Apps that talk over the node's loopback.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub with: Vec<String>,
    /// Spread apart: prefer nodes running **none** of these Apps — two Apps that must not
    /// share a failure domain, or that would compete for the same node-local resource.
    #[serde(default, rename = "awayFrom", skip_serializing_if = "Vec::is_empty")]
    pub away_from: Vec<String>,
    /// Make both lists **hard** constraints: a node that doesn't satisfy them is
    /// infeasible, and a replica that finds no such node stays pending instead of landing
    /// somewhere that merely scores worse. Default false (a preference).
    ///
    /// `required` + `with` is order-sensitive by nature — the App it names has to be
    /// placed before this one can follow it. Placement is level-triggered, so that
    /// resolves on a later pass rather than deadlocking, but a *pair* of Apps that each
    /// require the other can never start.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub required: bool,
}

/// A health probe against a replica's own IP. A TCP connect to `port` is the readiness
/// signal; if `path` is set, an HTTP GET of it expecting a 2xx. After `failure_threshold`
/// consecutive failures the agent restarts the replica (self-heal).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
pub struct Probe {
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_threshold: Option<u32>,
}

/// What backs a volume. Each variant carries only the settings that apply to it, so a
/// combination like "a host path with a reclaim policy" can't be written at all —
/// fleet never owns a host path, so reclaiming one is meaningless.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum VolumeSource {
    /// A fleet-managed per-replica directory (the default). fleet creates it, owns it,
    /// and reclaims it per the policy below.
    Managed {
        /// What happens to the data when the **App is deleted**: `"delete"` (default)
        /// reclaims the directory; `"retain"` keeps it as a `Released` Volume until an
        /// explicit `fleet delete volume`. Scale-down and reschedule never delete data.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reclaim: Option<String>,
    },
    /// An **existing host path** — a node resource the workload needs (a daemon's
    /// socket, an operator-managed data dir). fleet does not create, own, GC, or
    /// reclaim it, which is why there is no reclaim policy here.
    ///
    /// Two gates, because this is the one volume setting that names a path outside
    /// fleet's control:
    ///   * **cluster-admin only** — rejected from a namespace-scoped token, since a
    ///     tenant granting itself a node path would be privilege escalation;
    ///   * **the node must permit it** — each agent carries its own allow-list
    ///     (`--host-path-allow`, default empty) and refuses anything not on it, so a
    ///     node's exposure never depends on the control plane being trustworthy.
    HostPath {
        path: String,
        /// Share it read-only. Default false (read+write).
        #[serde(
            default,
            rename = "readOnly",
            skip_serializing_if = "std::ops::Not::not"
        )]
        read_only: bool,
    },
    /// A **`Config`** projected as files — one per key in its `data` map, named by the
    /// key. Always shared **read-only**: the content belongs to the object, and a
    /// workload that could edit it would only be editing a copy the agent overwrites.
    ///
    /// The agent rewrites the files whenever the Config changes, and that change does
    /// **not** roll the replica — content is deliberately outside the replica's config
    /// hash. A workload that needs live reload watches its own file.
    Config {
        /// The `Config` to project, in the App's namespace. Cross-namespace references
        /// are not possible by construction, which is what keeps a tenant's Configs
        /// inside its own namespace.
        name: String,
    },
    /// A **`Secret`** projected as files, decrypted on the node. Like a `Config` it is
    /// shared read-only and has no reclaim policy; unlike a `Config` the control plane
    /// cannot read it, and only a node running this replica is served the ciphertext.
    /// See `docs/secrets.md`.
    Secret {
        /// The `Secret` to project, in the App's namespace — same construction as
        /// `Config`: no namespace field, so a reference cannot cross one.
        name: String,
    },
}

impl Default for VolumeSource {
    fn default() -> Self {
        VolumeSource::Managed { reclaim: None }
    }
}

impl VolumeSource {
    /// The host path this source shares, if it is a host path.
    pub fn host_path(&self) -> Option<&str> {
        match self {
            VolumeSource::HostPath { path, .. } => Some(path),
            _ => None,
        }
    }
    /// Whether the share is read-only (host paths only; managed volumes are rw).
    pub fn read_only(&self) -> bool {
        matches!(
            self,
            VolumeSource::HostPath {
                read_only: true,
                ..
            }
        )
    }
    /// The reclaim policy, for a managed volume.
    pub fn reclaim(&self) -> Option<&str> {
        match self {
            VolumeSource::Managed { reclaim } => reclaim.as_deref(),
            _ => None,
        }
    }
    /// The `Config` this source projects, if it projects one.
    pub fn config(&self) -> Option<&str> {
        match self {
            VolumeSource::Config { name } => Some(name),
            _ => None,
        }
    }
    /// The `Secret` this source projects, if it projects one.
    pub fn secret(&self) -> Option<&str> {
        match self {
            VolumeSource::Secret { name } => Some(name),
            _ => None,
        }
    }
    /// Whether fleet owns durable data here. False for a host path (someone else's
    /// directory) and for a projection like `Config` (derived from an object, rebuilt on
    /// demand) — neither gets a `Volume` lifecycle record.
    pub fn is_managed_data(&self) -> bool {
        matches!(self, VolumeSource::Managed { .. })
    }
}

/// A volume mounted into every replica of an App. Its path is exposed as
/// `FLEET_VOLUME_<NAME>` (plus `env`, if set, so the app's own config var — e.g.
/// `PGDATA` — points at it). What backs it is [`VolumeSource`]; omit `source` for a
/// fleet-managed per-replica directory, which survives restart + reschedule-to-the
/// same node.
///
/// Unknown keys are an ERROR, not ignored: a volume that silently dropped a setting
/// would be a data-loss trap — a manifest saying `reclaim: retain` in the wrong place
/// would look accepted while the data was reclaimed on delete. Better a loud failure
/// the author fixes.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VolumeMount {
    /// Volume name (stable identity within the replica).
    pub name: String,
    /// App env var to set to the volume's path (e.g. "PGDATA"). Optional;
    /// `FLEET_VOLUME_<NAME>` is always injected regardless.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
    /// What backs this volume. Omitted = a fleet-managed directory.
    #[serde(default)]
    pub source: VolumeSource,
}

fn one() -> u32 {
    1
}

/// A Volume: the lifecycle record for persistent data. **One per (App, volume name)**
/// — not per replica, so object count scales with apps, never sandboxes (the scale
/// model); the per-replica detail is one compact `status.attachments` map
/// (`{replica → node}`), like App placement. The volume controller materializes these
/// from `AppSpec.volumes`, keeps status in sync, and on App deletion either deletes
/// the object (reclaim `delete`) or keeps it `Released` (reclaim `retain`) until an
/// explicit `fleet delete volume`. Node-side cleanup is level-triggered: an agent
/// reclaims a fleet-provisioned dir backed by neither a live App nor a Volume object.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
pub struct VolumeSpec {
    /// The owning App. Set on App-derived volumes (the controller manages their
    /// lifecycle). A Volume created directly (standalone, no `app`) is accepted and
    /// shown `Available`, but can't be consumed by an App yet — see the roadmap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    /// The volume name within the App (`AppSpec.volumes[].name`).
    pub volume: String,
    /// Reclaim policy (mirrored from the mount): `"delete"` (default) | `"retain"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reclaim: Option<String>,
    /// Volume type — the extension seam for future backends. `"local"` (a node-local
    /// directory, the default) is the only implemented type; unknown values are
    /// surfaced as a Warning event and never provisioned.
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub volume_type: Option<String>,
}

/// Whether a volume name is safe to use as a host path component AND unambiguous in
/// the `<app>.<volume>` Volume object name: letters, digits, `-`, `_` only — no `/`,
/// no `.`, no `..`. Rejecting `/`/`..` closes the path-traversal hole (a volume name
/// becomes a directory the agent creates and mounts); excluding `.` keeps the object
/// name injective, since the app part may itself contain `.`.
pub fn valid_volume_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

/// A `Config`: named data a workload reads as files, so settings live in the cluster
/// rather than baked into an image. Projected by `VolumeSource::Config`.
///
/// Not a secret: stored in plain text, readable back through the API, and replicated to
/// every control plane in the Raft log and its snapshots. Anything that must not be
/// readable belongs in a `Secret` — see `docs/secrets.md`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigSpec {
    /// key -> value. Each key becomes a **file name** in the projected directory and
    /// each value that file's contents, so keys are validated as filenames
    /// ([`valid_config_key`]) rather than as arbitrary strings.
    #[serde(default)]
    pub data: std::collections::BTreeMap<String, String>,
}

/// A `Secret`: named data a workload reads as files, **encrypted so the control plane
/// cannot read it**. Same mount shape as a `Config`; everything else differs.
///
/// The spec holds only ciphertext and per-recipient wrapped keys ([`envelope::Sealed`]).
/// A `GET` never returns them — the apiserver redacts the spec — so a secret is
/// write-only over the API even for a cluster admin. See `docs/secrets.md`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretSpec {
    /// key -> sealed value. One file per key, exactly like a `Config`; each value is
    /// sealed independently so a single key can be rotated without re-wrapping the rest.
    #[serde(default)]
    pub data: std::collections::BTreeMap<String, crate::envelope::Sealed>,
}

/// A `Trustee`: an enrolled operator device (a laptop) that can recover Secrets.
///
/// A trustee holds a wrapped copy of **every** Secret, which is what makes it the recovery
/// path when every node holding one is gone — the case where a cluster is rebuilt from a
/// snapshot onto fresh hardware. It never joins the cluster, never runs workloads, and
/// never appears in `fleet get nodes`.
///
/// Only the PUBLIC half is ever stored here. The private key is generated on the device
/// and stays in its Secure Enclave, so this object is not sensitive — but the set of
/// trustees is exactly the set of parties that can recover everything, so who is in it
/// matters a great deal.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrusteeSpec {
    /// X9.63 uncompressed P-256 public key, base64 — what Secrets are wrapped to.
    pub public_key: String,
    /// Free-form note (which laptop, whose, where it lives). Recovery is a human
    /// procedure; the operator running it months later needs to know which device to find.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// The recipient id for a trustee — the counterpart of `node:<name>`.
pub fn trustee_id(name: &str) -> String {
    format!("trustee:{name}")
}

/// The recipient id for a node. Lives here beside [`trustee_id`] because the id format is
/// part of the envelope contract, not any one crate's detail: the control plane, the agent
/// and the CLI all have to spell it the same way or a wrap goes unfound.
pub fn node_id(node: &str) -> String {
    format!("node:{node}")
}

/// The most a single `Config` may carry, in bytes of keys + values.
///
/// Configs live in the Raft log and in every snapshot, replicated to every control
/// plane — the scale model's "desired state is small and low-churn". Without a cap, one
/// object could bloat the log for the whole cluster, and the failure would show up as
/// slow Raft rather than as anything pointing back here. 256 KiB is far above real
/// config and far below a problem.
pub const CONFIG_MAX_BYTES: usize = 256 * 1024;

/// Whether a `Config` key is safe as a file name. It becomes a path component in a
/// directory the agent creates and mounts, so the traversal rules from
/// [`valid_volume_name`] apply — no `/`, no `..`, nothing hidden. A leading `.` is
/// refused too: a dotfile is easy to miss when eyeballing a mounted directory, and
/// `.`/`..` themselves are not names at all.
pub fn valid_config_key(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('.')
        && !s.starts_with('-')
        && !s.contains('/')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// The Volume object's name for an (app, volume) pair. **Injective**: because a volume
/// name never contains `.` (see [`valid_volume_name`]), the final `.` unambiguously
/// splits app from volume, so two distinct pairs can never collapse onto one object
/// (which would corrupt the lifecycle record and defeat `reclaim: retain`).
pub fn volume_object_name(app: &str, volume: &str) -> String {
    format!("{app}.{volume}")
}

/// A replica's name: `<app>-<index>`. Spelled once here because the scheduler, the
/// agents, the rollout budget and the CLI all have to agree on it — an index is an App's
/// only per-replica identity, and everything from volume directories to Service endpoints
/// is keyed by the name it produces.
pub fn replica_name(app: &str, index: u32) -> String {
    format!("{app}-{index}")
}

/// The index in `<app>-<index>`, or `None` when `replica` is not one of `app`'s. The
/// inverse of [`replica_name`]; an App name may itself contain `-`, so the app prefix is
/// matched explicitly rather than split off the last `-`.
pub fn replica_index(app: &str, replica: &str) -> Option<u32> {
    replica
        .strip_prefix(app)
        .and_then(|r| r.strip_prefix('-'))
        .and_then(|i| i.parse().ok())
}

/// A Service: a stable name for an App's replicas. The service controller keeps
/// `status.endpoints` in sync with where the replicas actually run.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
pub struct ServiceSpec {
    /// The App whose replicas back this service.
    pub app: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
}

/// An Ingress: expose a Service to the outside world. Each node runs a TCP gateway
/// that listens on `port` and load-balances connections across the Service's replicas.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
pub struct IngressSpec {
    /// External TCP port each node's gateway listens on.
    pub port: u16,
    /// The Service to forward to (its endpoints carry the target port).
    pub service: String,
}

/// A NetworkPolicy: who may reach `target`, and who `target` may reach. Both directions
/// cover **TCP and UDP**. Apps with no policy stay open (default allow).
///
/// The two lists are independent, and each one's *presence* is what switches its direction
/// to default-deny:
///
///   * `allow_from` — only these Apps' sandboxes may open a connection to the target.
///   * `allow_to` — the target may only open connections to these Apps, **within the
///     cluster**. Egress to anything outside the overlay range (the internet, a database
///     on the corporate network) is untouched; what a sandbox may reach off-cluster is a
///     `dsbx` question (`allow_network` / `network_ports`), not an orchestration one.
///     Scoping it this way is also what stops an egress policy from quietly breaking image
///     pulls and DNS.
///
/// A policy naming **neither** list denies all inbound — the lock-down idiom that a bare
/// `target:` has always meant. Spelling that rule out because it is the one place the
/// "presence switches the direction on" reading needs a tie-breaker.
///
/// A port published by an `Ingress` stays reachable regardless: exposing a port to the
/// outside world is itself a grant, and a policy that silently took an App off its own
/// Ingress would be a trap. Every other port of the App stays behind the deny.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
pub struct NetworkPolicySpec {
    /// The App this policy protects.
    pub target: String,
    /// Apps allowed to reach the target. Present (even empty) = default-deny inbound;
    /// empty specifically = deny all inbound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_from: Option<Vec<String>>,
    /// Apps the target may reach inside the cluster. Present (even empty) = default-deny
    /// cluster egress; empty specifically = the target may not open a connection to any
    /// sandbox at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_to: Option<Vec<String>>,
}

impl NetworkPolicySpec {
    /// Does this policy restrict who may reach the target?
    ///
    /// True when `allow_from` is given, **and** for a policy that names neither list — a
    /// bare `target:` has always meant "deny all inbound", and reading it as "restrict
    /// nothing" would silently open an App that an operator locked down.
    pub fn restricts_inbound(&self) -> bool {
        self.allow_from.is_some() || self.allow_to.is_none()
    }

    /// The inbound allow-list (empty when the policy denies everything inbound).
    pub fn inbound(&self) -> &[String] {
        self.allow_from.as_deref().unwrap_or(&[])
    }
}

impl Resources {
    fn is_default(&self) -> bool {
        self.cpu.is_none() && self.memory.is_none() && !self.gpu
    }
}

/// A Node's advertised capacity (set by its agent) plus what the control plane
/// derives about it on read.
///
/// Typed so the shape is in the generated OpenAPI: a status is what a dashboard
/// renders most, and an untyped `status` object means every consumer guesses. Every
/// field is `default`ed — a status is assembled by several writers (the agent, the
/// scheduler, the subnet/overlay controllers) and no single one of them sets all of it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
pub struct NodeStatus {
    #[serde(default)]
    pub cpu_cores: f64,
    #[serde(default)]
    pub memory_bytes: u64,
    #[serde(default)]
    pub gpu: bool,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub ready: bool,
    /// Sandboxes the node reported this heartbeat. Injected on read from in-memory
    /// liveness, never stored per tick — see the scale model.
    #[serde(default)]
    pub sandbox_count: u32,
    /// The agent's API address (`host:port`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub address: String,
    /// Unix seconds of the last heartbeat the control plane recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat: Option<u64>,
    /// How stale that heartbeat is right now. Injected on read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_age_secs: Option<u64>,
    /// The node's per-sandbox IP range on the overlay.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub subnet: String,
    /// Where peers reach this node's overlay tunnel.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub overlay_endpoint: String,
    /// Resources the scheduler has committed to replicas placed here. Derived from
    /// App placements and only present when a read asks for it (`?allocation=true`)
    /// — computing it costs a scan of every App's placement map.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocated: Option<Allocation>,
    /// What this node's sandboxes are actually consuming, as its agent last reported.
    /// Absent when the agent does not measure — which must not be read as idle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<NodeUsage>,
}

/// A Node's spec: the operator-set scheduling switches behind `fleet cordon`/`drain`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
pub struct NodeSpec {
    /// Cordoned: keeps its existing replicas, takes no new ones.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unschedulable: bool,
    /// Draining: existing replicas are evicted and rescheduled elsewhere.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub draining: bool,
}

/// Committed CPU + memory, in the same units a Node advertises capacity in.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
pub struct Allocation {
    pub cpu_cores: f64,
    pub memory_bytes: u64,
}

/// What a node's sandboxes are MEASURED to be using, as opposed to what their Apps
/// reserved.
///
/// The distinction is the whole point: `Allocation` is arithmetic over App specs, and an
/// App that declares no `resources` contributes nothing to it however hard it works. This
/// is the other number — sampled from the process groups by the node's agent and reported
/// on its heartbeat, so it lives in memory on the control plane and is folded into a
/// Node's status on read, never stored.
///
/// Lives here, beside the status it appears in, so the control plane and the generated
/// API types cannot disagree about its shape.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
pub struct NodeUsage {
    /// Percent of ONE core, summed across the node's sandboxes: 250.0 is two and a half
    /// cores' worth of work, on a machine that may have far more.
    pub cpu_percent: f64,
    pub memory_bytes: u64,
    /// How many sandboxes contributed a CPU figure. A sandbox seen only once has no rate
    /// yet, so this can be lower than the sandbox count without anything being wrong.
    #[serde(default)]
    pub sampled: u32,
}

/// What one sandbox is consuming, as its node last reported it.
///
/// The per-replica counterpart to [`NodeUsage`]: the node figure is this summed over the
/// sandboxes on a machine, so a caller can go from "this node is busy" to "and it is this
/// replica doing it" without a second round trip.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
pub struct SandboxUsage {
    /// Percent of ONE core (250.0 = two and a half cores busy). Absent until the agent
    /// has two samples to measure a rate between — CPU time is cumulative, so a sandbox
    /// seen once has no rate yet. Absent is **not** zero: a replica that has just started
    /// and is pegging a core is exactly where a wrong 0% misleads most.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f64>,
    /// Physical footprint summed over the sandbox's process group.
    pub memory_bytes: u64,
    /// Live processes in that group.
    #[serde(default)]
    pub processes: u32,
}

/// An App's observed state, written by the scheduler.
///
/// `replicas` is desired, `scheduledReplicas` is what the scheduler placed, and
/// `readyReplicas` is what the agents actually report running and passing their
/// health check. The last two differ whenever a replica is placed but cannot start
/// (bad image, crash loop) — which is exactly the case an operator needs to see.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
pub struct AppStatus {
    #[serde(default)]
    pub replicas: u32,
    #[serde(default, rename = "readyReplicas")]
    pub ready_replicas: u32,
    #[serde(default, rename = "scheduledReplicas")]
    pub scheduled_replicas: u32,
    /// Replicas the nodes report running the **current** spec. `updatedReplicas <
    /// replicas` is a roll in flight — or a canary deliberately holding the rest back.
    #[serde(default, rename = "updatedReplicas")]
    pub updated_replicas: u32,
    /// The replicas the control plane authorizes to be recreated **right now**.
    ///
    /// The rolling-update budget (`max_unavailable` / `max_surge`) is a property of the
    /// App, not of any one machine, so the decision is made here — once, against the whole
    /// cluster's readiness — and the agents only execute it. A node that owns a replica
    /// named here stops it; the next reconcile starts it again on the current spec.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rolling: Vec<String>,
    /// replica name (`<app>-<index>`) -> node it is placed on. One compact map per
    /// App is how placement stays off the object count — there is no per-sandbox object.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub placement: BTreeMap<String, String>,
    /// replica name -> the sandbox's overlay IP, as its node reported it.
    ///
    /// Injected on read from in-memory liveness and **never stored**, like `usage`. This is
    /// the App's *identity on the network*, and it is published because policy needs it:
    /// `NetworkPolicy` compiles to firewall rules between addresses, and deriving those
    /// addresses from Service endpoints instead — the obvious shortcut, since Services
    /// already carry them — quietly makes policy mean something else. Endpoints exist only
    /// for Apps that publish `ports`, and they are gated on readiness, so an App with no
    /// ports could be named in a policy and silently match nothing, and a source App whose
    /// replicas went briefly unready would lose its grants mid-flight.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub addresses: BTreeMap<String, String>,
    /// replica name -> what that sandbox is measured to be consuming right now.
    ///
    /// Injected on read from in-memory liveness and **never stored**, exactly like a
    /// Node's `used`: it changes every few seconds for every replica in the cluster, and
    /// writing that durably is the churn the scale model exists to forbid. Bounded by
    /// this App's own replica count, so the object stays compact.
    ///
    /// A replica missing from the map has not been measured (an older agent, a runtime
    /// that cannot sample, a sandbox that is not running) — which is not the same as idle.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub usage: BTreeMap<String, SandboxUsage>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The canary gate is a percentage rounded UP, so any non-zero percentage always lets
    /// at least one replica through — a canary that rolled nothing would be indistinguishable
    /// from a paused rollout, and 0 already means exactly that.
    #[test]
    fn canary_limit_rounds_up_and_clamps() {
        let at = |replicas, canary| {
            AppSpec {
                replicas,
                canary,
                ..Default::default()
            }
            .canary_limit()
        };
        assert_eq!(at(4, None), 4, "no canary -> every replica");
        assert_eq!(at(4, Some(100)), 4);
        assert_eq!(at(4, Some(25)), 1);
        assert_eq!(at(4, Some(50)), 2);
        assert_eq!(at(3, Some(50)), 2, "ceil(1.5)");
        assert_eq!(at(10, Some(1)), 1, "1% of 10 still rolls one");
        assert_eq!(at(4, Some(0)), 0, "0 pauses the roll");
        assert_eq!(at(0, Some(50)), 0, "no replicas, nothing to roll");
    }

    /// `<app>-<index>` round-trips, and a name that merely starts with the App's is not
    /// one of its replicas — App names may contain `-`, so `web-api-0` belongs to
    /// `web-api`, never to `web`.
    #[test]
    fn replica_names_round_trip() {
        assert_eq!(replica_name("web", 3), "web-3");
        assert_eq!(replica_index("web", "web-3"), Some(3));
        assert_eq!(replica_index("web", "web-api-0"), None);
        assert_eq!(replica_index("web-api", "web-api-0"), Some(0));
        assert_eq!(replica_index("web", "web"), None);
        assert_eq!(replica_index("web", "other-0"), None);
    }
}
