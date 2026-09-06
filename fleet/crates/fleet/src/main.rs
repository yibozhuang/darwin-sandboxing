// SPDX-License-Identifier: MIT

//! fleet — the single orchestrator binary. One binary, several modes: `server`
//! (control plane), and later `agent` (node) and client subcommands. Local dev and
//! a datacenter run the same binary; only flags differ.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::sync::Arc;

use fleet::client::{parse_manifests, Client};

#[derive(Parser)]
#[command(name = "fleet", about = "Orchestrator for darwin sandboxes")]
struct Cli {
    /// Control-plane API address for client commands (or $FLEET_SERVER).
    #[arg(
        long,
        global = true,
        env = "FLEET_SERVER",
        default_value = "http://127.0.0.1:7070"
    )]
    server: String,
    /// Namespace for client commands.
    #[arg(short, long, global = true, default_value = "default")]
    namespace: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // Server carries many optional flags; fine for a CLI
enum Cmd {
    /// Run the control plane (apiserver). In-memory, durable (--data-dir), or a
    /// Raft consensus group (--raft).
    Server {
        /// Address to serve the API on.
        #[arg(long, default_value = "127.0.0.1:7070")]
        listen: String,
        /// Persist state to this directory (durable across restarts). Omit for an
        /// ephemeral in-memory control plane.
        #[arg(long)]
        data_dir: Option<std::path::PathBuf>,
        /// Run the control plane as a Raft consensus group (HA). Implied by --join.
        #[arg(long)]
        raft: bool,
        /// This node's Raft id (unique across the cluster). Auto-derived from the
        /// advertised address if omitted, so you rarely set it.
        #[arg(long)]
        raft_id: Option<u64>,
        /// Address peers use to reach this node (default: --listen).
        #[arg(long)]
        raft_addr: Option<String>,
        /// Add this node to an existing cluster: the URL of any control-plane member.
        /// Implies --raft. Pair with --data-dir for durability.
        #[arg(long)]
        join: Option<String>,
        /// Join as a non-voting learner (read replica) instead of a voter. Learners
        /// scale reads without enlarging the write quorum — use these to grow the
        /// control plane past 3–5 voters.
        #[arg(long)]
        learner: bool,
        /// Admin bearer token — full access (clients send $FLEET_TOKEN).
        #[arg(long, env = "FLEET_TOKEN")]
        token: Option<String>,
        /// Read the admin bearer token from this file (first line).
        #[arg(long)]
        token_file: Option<std::path::PathBuf>,
        /// Read-only bearer token — GET only (repeatable).
        #[arg(long = "viewer-token")]
        viewer_tokens: Vec<String>,
        /// Namespace-scoped admin token for multi-tenancy, as `namespace:token` — full
        /// read/write within that namespace only (repeatable).
        #[arg(long = "ns-token")]
        ns_tokens: Vec<String>,
        /// Trust OIDC bearer tokens from this issuer (its discovery + JWKS). This is the
        /// human-login path (the CLI's `fleet login` and the browser UI); a token's group
        /// claim maps to a role. Like a Kubernetes apiserver's `--oidc-issuer-url`.
        #[arg(long = "oidc-issuer", env = "FLEET_OIDC_ISSUER")]
        oidc_issuer: Option<String>,
        /// Acceptable `aud` on OIDC tokens (typically fleet's client id). Repeatable.
        #[arg(long = "oidc-audience")]
        oidc_audiences: Vec<String>,
        /// The token claim carrying the caller's groups (default `groups`).
        #[arg(long = "oidc-groups-claim", default_value = "groups")]
        oidc_groups_claim: String,
        /// A group whose members are cluster admins (repeatable).
        #[arg(long = "oidc-admin-group")]
        oidc_admin_groups: Vec<String>,
        /// A group whose members are read-only viewers (repeatable).
        #[arg(long = "oidc-viewer-group")]
        oidc_viewer_groups: Vec<String>,
        /// The token claim used to name the caller in logs (default `preferred_username`).
        #[arg(long = "oidc-username-claim", default_value = "preferred_username")]
        oidc_username_claim: String,
        /// OIDC client id for the **browser login** (the control plane's BFF). With the
        /// secret + redirect below, this enables `/auth/*` so the dashboard signs in via the
        /// issuer and the browser holds only a session cookie. Omit to leave the UI on
        /// paste-a-token.
        #[arg(long = "oidc-client-id")]
        oidc_client_id: Option<String>,
        /// OIDC client secret for the browser login (confidential client). Prefer the env
        /// var so it stays out of `ps`/argv.
        #[arg(long = "oidc-client-secret", env = "FLEET_OIDC_CLIENT_SECRET")]
        oidc_client_secret: Option<String>,
        /// The browser-login redirect URL registered with the issuer — this control plane's
        /// public URL + `/auth/callback` (e.g. `https://cp.example:7070/auth/callback`).
        #[arg(long = "oidc-redirect-url")]
        oidc_redirect_url: Option<String>,
        /// The CA (PEM) this cluster is rooted in — served at `GET /bootstrap` so new
        /// nodes and clients can fetch and pin it. Set by `fleet bootstrap server`.
        #[arg(long)]
        ca: Option<std::path::PathBuf>,
        /// The CA's private key (PEM). Enables `POST /api/v1/csr`, so nodes can be issued
        /// their own short-lived identity instead of sharing one cluster token. The most
        /// sensitive file in the cluster — it never leaves the control plane.
        #[arg(long)]
        ca_key: Option<std::path::PathBuf>,
        /// The address to advertise to nodes/clients (e.g. `https://alpha.local:7070`).
        /// Returned by `/bootstrap`; defaults to `--listen`.
        #[arg(long)]
        advertise: Option<String>,
        /// Serve the API over HTTPS with this cert (PEM) + --tls-key.
        #[arg(long)]
        tls_cert: Option<std::path::PathBuf>,
        /// Private key (PEM) for --tls-cert.
        #[arg(long)]
        tls_key: Option<std::path::PathBuf>,
        /// Require a client cert signed by this CA (mutual TLS).
        #[arg(long)]
        tls_client_ca: Option<std::path::PathBuf>,
        /// This control plane's own client certificate (PEM), for dialing a node's
        /// mTLS-only `/logs`+`/exec` endpoint when proxying `fleet logs`/`fleet exec`.
        /// Pair with --tls-client-key; typically `client.pem` from the cluster PKI.
        #[arg(long)]
        tls_client_cert: Option<std::path::PathBuf>,
        /// Private key (PEM) for --tls-client-cert.
        #[arg(long)]
        tls_client_key: Option<std::path::PathBuf>,
        /// Serve cluster DNS (*.fleet) on this UDP address (e.g. 127.0.0.1:15353).
        #[arg(long)]
        dns: Option<String>,
        /// Also run a node agent in-process (single-machine dev; P1 vertical slice).
        #[arg(long)]
        agent: bool,
        /// Use the in-memory mock runtime instead of the real keg/dsbx runtime
        /// (for developing the control plane without dsbx).
        #[arg(long)]
        mock_runtime: bool,
    },
    /// Run a node agent that connects to a remote control plane (--server) and runs
    /// this node's sandboxes. A real cluster = one `server` + many `agent`s.
    Agent {
        /// This node's name (default: the machine hostname).
        #[arg(long)]
        node: Option<String>,
        /// This node's reachable IP for overlay peering. `auto` detects the interface facing
        /// the control plane at startup; a hostname is resolved; a literal IP is used as-is.
        /// Prefer `auto` so a DHCP change (e.g. across a reboot) self-heals instead of leaving a
        /// stale IP here. The control plane reaches the log endpoint by the node's *name* (its
        /// certificate's only valid host), not this.
        #[arg(long, default_value = "127.0.0.1")]
        advertise: String,
        /// Cluster DNS ("host:port"); installs /etc/resolver/fleet so this node's sandboxes
        /// resolve *.fleet (root). `host` may be a hostname — resolved at startup, so pointing it
        /// at the DNS node's name keeps it valid when that node's IP changes.
        #[arg(long)]
        dns: Option<String>,
        /// Join the cross-node overlay (utun + UDP); needs root. Uses --advertise as
        /// this node's reachable IP for peers.
        #[arg(long)]
        overlay: bool,
        /// Reconcile/poll interval, seconds.
        #[arg(long, default_value = "2")]
        resync: u64,
        /// Use the in-memory mock runtime (no dsbx).
        #[arg(long)]
        mock_runtime: bool,
        /// Permit an App's `hostPath` volume to share this path (repeatable; also
        /// $FLEET_HOST_PATH_ALLOW, colon-separated). EMPTY BY DEFAULT — this node
        /// shares nothing until you say so. Anything not listed is refused, so what a
        /// node exposes never depends on the control plane or a manifest.
        #[arg(long = "host-path-allow")]
        host_path_allow: Vec<String>,
    },
    /// Create a Secret: values are sealed on THIS machine and uploaded encrypted.
    ///
    /// The control plane stores ciphertext it cannot read, and a Secret can never be read
    /// back through the API — not even by a cluster admin.
    Secret {
        #[command(subcommand)]
        action: SecretAction,
    },
    /// Manage trustees: operator devices that can recover Secrets.
    Trustee {
        #[command(subcommand)]
        action: TrusteeAction,
    },
    /// Back up every cluster resource to a file. Cluster-admin only.
    ///
    /// Cluster RESOURCES only: not node-local volume data, and not the control plane's
    /// `/var/lib/fleet` (CA + tokens) — back that up separately or a restore cannot
    /// authenticate anything.
    Snapshot {
        /// Where to write it (0600).
        #[arg(short, long, default_value = "fleet-snapshot.json")]
        out: std::path::PathBuf,
    },
    /// Replay a snapshot into a cluster. Re-runnable: objects that already exist are
    /// skipped rather than failing the restore.
    Restore {
        #[arg(short, long)]
        file: std::path::PathBuf,
        /// Print what would be restored and change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Also restore Trustees. OFF by default: a trustee can decrypt every Secret, and
        /// every Secret created after a restore is wrapped for every trustee — so
        /// restoring one from a snapshot you did not produce would hand its author access
        /// to your future secrets. Use this only for your own snapshot.
        #[arg(long)]
        with_trustees: bool,
        /// Migrate into a cluster that has its own nodes, rather than rebuilding the one
        /// the snapshot came from: skip the snapshot's `Node` objects.
        ///
        /// A Node describes a machine that did not come along. Restored into a live
        /// cluster it never heartbeats, so it sits NotReady forever next to the real
        /// nodes — nothing reaps it. Apps need no such handling: the scheduler drops
        /// placements naming nodes it doesn't have and re-places on its own.
        #[arg(long)]
        migrate: bool,
    },
    /// List resources of a kind (optionally one by name).
    Get { kind: String, name: Option<String> },
    /// Create or update resources from a YAML/JSON manifest.
    Apply {
        #[arg(short, long)]
        file: std::path::PathBuf,
    },
    /// Show an App's logs (each replica, from the node running it).
    Logs { app: String },
    /// Print fleet and dsbx versions.
    Version,
    /// Sign in with OIDC (the device flow), storing the resulting token as this CLI's
    /// credential. Run `fleet config fetch` first so the CLI knows the control plane; the
    /// issuer/client are remembered after the first login, so later logins need no flags.
    Login {
        /// The OIDC issuer URL. Remembered after the first login.
        #[arg(long = "oidc-issuer")]
        issuer: Option<String>,
        /// The OIDC client id for the CLI (a public client). Remembered after the first login.
        #[arg(long = "oidc-client-id")]
        client_id: Option<String>,
        /// OIDC scopes to request.
        #[arg(long, default_value = "openid profile email groups")]
        scopes: String,
    },
    /// Manage this machine's client config (`~/.fleet/config.toml`).
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Install fleet as a launchd service on this machine (needs root).
    Bootstrap {
        #[command(subcommand)]
        action: BootstrapAction,
    },
    /// Run a command inside one of an App's replicas.
    Exec {
        app: String,
        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },
    /// Show one resource's full detail + its related events.
    Describe { kind: String, name: String },
    /// Delete a resource by kind + name.
    Delete { kind: String, name: String },
    /// Set an App's replica count.
    Scale { app: String, replicas: u32 },
    /// Inspect or steer an App's rolling update.
    Rollout {
        #[command(subcommand)]
        action: RolloutAction,
    },
    /// Mark a node unschedulable (keeps its existing replicas).
    Cordon { node: String },
    /// Make a cordoned/draining node schedulable again.
    Uncordon { node: String },
    /// Cordon a node and evict its replicas (reschedule them elsewhere).
    Drain {
        node: String,
        /// Drain even if this node holds the last live copy of a Secret.
        #[arg(long)]
        force: bool,
    },
    /// Mint a one-time ticket authorizing a node to obtain its own certificate — run this
    /// before `fleet bootstrap agent` on that node. Cluster-admin only.
    JoinTicket {
        /// The node this ticket is for; that node's `--node` must match exactly.
        #[arg(long)]
        node: String,
        /// Seconds until the ticket expires unused (default: 3600).
        #[arg(long)]
        ttl_secs: Option<u64>,
    },
    /// Generate a TLS PKI (CA + server + client certs) into a directory.
    GenCerts {
        #[arg(long, default_value = "certs")]
        dir: std::path::PathBuf,
        /// Extra DNS names / IPs the server cert is valid for (repeatable).
        #[arg(long = "san")]
        sans: Vec<String>,
    },
    /// Raft cluster status, or `raft remove <id>` to drop a node.
    Raft {
        #[command(subcommand)]
        action: Option<RaftAction>,
    },
}

#[derive(Subcommand)]
enum RaftAction {
    /// Remove a node from the cluster's voter set.
    Remove { id: u64 },
}

/// Show a token's shape without leaking it: keep the non-secret prefix
/// (`flt_<role>_<ca-fingerprint>_`) and mask the secret.
fn redact(token: &str) -> String {
    match token.rsplit_once('_') {
        Some((prefix, secret)) if !secret.is_empty() => format!("{prefix}_{}", "*".repeat(8)),
        _ => "*".repeat(8),
    }
}

#[derive(Subcommand)]
enum BootstrapAction {
    /// Stand up a control plane here: mint a PKI + tokens, run it under launchd, and
    /// print the tokens (admin for you, node for joining agents). Idempotent.
    Server {
        /// The hostname nodes and clients will dial, e.g. `alpha.local`. It goes in
        /// the server certificate, so it must be the name they actually use.
        #[arg(long)]
        advertise: String,
        /// Address to listen on (default: all interfaces, so other nodes can reach it).
        #[arg(long, default_value = "0.0.0.0:7070")]
        listen: String,
    },
    /// Join this machine to a cluster as a node, under launchd. Run this on every node —
    /// including the machine running the control plane.
    Agent {
        /// The control plane, e.g. `https://alpha.local:7070`.
        #[arg(long)]
        server: String,
        /// The node token (`flt_node_…`) from `fleet bootstrap server`.
        #[arg(long, env = "FLEET_TOKEN")]
        token: String,
        /// This node's one-time join ticket, from `fleet join-ticket --node <name>` — run
        /// on the control plane (or any admin-authenticated client) right before joining.
        /// Required: it's what proves the control plane should issue *this* node's
        /// identity rather than any name the node token's holder asks for.
        #[arg(long, env = "FLEET_JOIN_TICKET")]
        join_ticket: String,
        /// This node's name in the cluster (default: its hostname). Must match the name
        /// the join ticket was minted for.
        #[arg(long)]
        node: Option<String>,
        /// The address other components use to reach this node (default: its hostname).
        #[arg(long)]
        advertise: Option<String>,
        /// Reconcile/heartbeat interval in seconds (default: the agent's own default, 2).
        /// Raising it trades reconcile latency for fewer timer wakeups on this node and
        /// fewer requests to the control plane — worth it on power-conscious fleets.
        #[arg(long)]
        resync: Option<u64>,
        /// Permit an App's `hostPath` volume to share this path (repeatable). EMPTY BY
        /// DEFAULT — this node shares nothing until you say so. Written into the launchd
        /// service's environment as `$FLEET_HOST_PATH_ALLOW`, so it survives restarts
        /// without hand-editing the plist; anything not listed is refused by the agent.
        #[arg(long = "host-path-allow")]
        host_path_allow: Vec<String>,
        /// Join the cross-node overlay (utun + UDP), as `fleet agent --overlay`. Without
        /// it a node has per-sandbox IPs but no cross-node mesh, so Services/Ingress only
        /// resolve node-locally. Baked into the launchd service here so it survives a
        /// re-bootstrap — which regenerates the plist and would otherwise drop it.
        #[arg(long)]
        overlay: bool,
        /// Cluster DNS (`ip:port`), as `fleet agent --dns`: installs `/etc/resolver/fleet`
        /// so this node resolves `*.fleet`. Same reason as `--overlay` for putting it
        /// here rather than editing the plist by hand.
        #[arg(long)]
        dns: Option<String>,
    },
}

#[derive(Subcommand)]
enum TrusteeAction {
    /// Enroll THIS machine as a trustee: generate a Secure Enclave key here, publish only
    /// its public half, and re-wrap every existing Secret for it.
    ///
    /// A trustee can recover every Secret in the cluster, so enroll only devices you would
    /// trust with all of them — and enroll at least two, in different places: adding one
    /// later needs an existing holder online, and losing every trustee AND every node
    /// makes the secrets unrecoverable.
    Enroll {
        /// Name for this device in the cluster (e.g. `laptop-a`).
        name: String,
        /// A note for whoever runs a recovery months from now: which machine, whose, where.
        #[arg(long)]
        description: Option<String>,
    },
    /// Re-wrap every Secret this device can open for the current cluster's nodes.
    ///
    /// This is the recovery step after migrating or rebuilding onto NEW hardware. Secrets
    /// travel in a snapshot, but their wrapped keys address the old machines' Secure
    /// Enclaves — on new nodes not one of those keys exists, so nothing in the cluster can
    /// open them and no node can re-wrap for another. A trustee breaks the deadlock: it
    /// unwraps here, in this device's Enclave, and re-wraps for the new nodes.
    ///
    /// Run it on a device enrolled as a trustee BEFORE the migration. If no enrolled
    /// trustee survives, the secrets cannot be recovered onto new nodes at all.
    Reseed {
        /// The trustee name this device enrolled as (its key is under
        /// `/var/lib/fleet/trustee`, written by `fleet trustee enroll`).
        name: String,
        /// How many of the cluster's nodes to wrap for. The holder controller spreads it
        /// further from there; this only has to be enough to bootstrap.
        #[arg(long, default_value = "5")]
        holders: usize,
        /// Report what would be re-wrapped and change nothing.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum SecretAction {
    /// Seal values and create the Secret.
    Create {
        name: String,
        /// `KEY=VALUE`, repeatable. Beware shell history for real credentials — prefer
        /// `--from-file`.
        #[arg(long = "from-literal")]
        from_literal: Vec<String>,
        /// `KEY=PATH`, repeatable: the file's contents become the value.
        #[arg(long = "from-file")]
        from_file: Vec<String>,
    },
}

/// `fleet rollout …` — the imperative half of a rolling update.
///
/// `spec.canary` declares *how far* a roll may advance on its own; promoting is a separate,
/// deliberate act on the live object, the same shape as `fleet cordon` flipping a Node's
/// `spec.unschedulable`. Re-applying the manifest re-arms the canary, which is what an
/// operator wants: a new spec is a new rollout, and it should stop at the gate again.
#[derive(Subcommand)]
enum RolloutAction {
    /// How far an App's roll has got: replicas updated, and what is holding the rest.
    Status { app: String },
    /// Open a canary gate: let the roll advance to every replica.
    Promote { app: String },
    /// Hold a roll where it is (`canary: 0`) — nothing more is recreated until it is
    /// promoted. Replicas already on the new spec stay on it; this stops the roll, it
    /// does not undo it.
    Pause { app: String },
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Fetch this cluster's config from its control plane and save it to
    /// `~/.fleet/config.toml`. Also the recovery path if that file is lost — just run it
    /// again with a valid token. The token pins the cluster CA, so the control plane is
    /// verified before the token is ever sent.
    Fetch {
        /// Control-plane address, e.g. `https://alpha.local:7070`.
        #[arg(long)]
        server: String,
        /// A cluster token (`flt_admin_…`), from `fleet bootstrap server`.
        #[arg(long, env = "FLEET_TOKEN")]
        token: String,
    },
    /// Show the saved config (the token is redacted).
    Show,
}

/// Ask an existing cluster (via the leader's API address) to admit this node.
/// Retries a few times, since the leader starts replicating to us immediately and
/// our own `/raft` endpoints need a moment to come up.
async fn join_cluster(leader: String, id: u64, addr: String, voter: bool) {
    let leader = leader.trim_end_matches('/').to_string();
    for attempt in 1..=20 {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let (leader, addr) = (leader.clone(), addr.clone());
        let res = tokio::task::spawn_blocking(move || {
            fleet_api::client::build_agent()
                .post(&format!("{leader}/raft/join"))
                .send_json(serde_json::json!({ "id": id, "addr": addr, "voter": voter }))
                .map_err(|e| e.to_string())
                .and_then(|r| r.into_string().map_err(|e| e.to_string()))
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        match res {
            Ok(body) if !body.contains("Err") => {
                tracing::info!(id, "joined raft cluster");
                return;
            }
            other => tracing::warn!(attempt, "join not yet accepted: {other:?}"),
        }
    }
    tracing::error!(id, "gave up joining raft cluster");
}

use fleet::derive_raft_id;

/// Print how to grow the cluster (add nodes / add control-plane replicas) once the
/// control plane is up.
fn print_join_hints(api_url: &str, ha: bool) {
    eprintln!("\n  control plane ready — API at {api_url}");
    eprintln!("  ├─ run a workload:   fleet --server {api_url} apply -f app.yaml");
    eprintln!("  ├─ join a node:      fleet agent --server {api_url}");
    if ha {
        eprintln!("  └─ add control plane: fleet server --join {api_url} --raft-addr <this-host>:7070 --data-dir <dir>\n");
    } else {
        eprintln!("  └─ HA control plane: restart with --raft --data-dir <dir>, then --join to add members\n");
    }
}

/// The machine hostname, or a pid-based fallback.
fn default_node_name() -> String {
    std::process::Command::new("hostname")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("node-{}", std::process::id()))
}

/// Bare `host:port` from a server URL (`https://host:port/…`), for use as a reachability probe.
fn server_authority(server_url: &str) -> Option<String> {
    let rest = server_url
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(server_url);
    let authority = rest.split(['/', '?']).next().unwrap_or(rest);
    (!authority.is_empty()).then(|| authority.to_string())
}

/// Turn a `--advertise` value into a concrete IP for the overlay endpoint. A literal IPv4 is
/// authoritative; `"auto"` detects the local IP facing the control plane; anything else is treated
/// as a hostname and resolved. Falls back to the value verbatim if detection fails, so a
/// misconfigured node fails loudly at peering rather than silently here.
fn resolve_advertise(advertise: &str, server_url: &str) -> String {
    if advertise.parse::<std::net::Ipv4Addr>().is_ok() {
        return advertise.to_string();
    }
    let detected = if advertise == "auto" {
        // Probe the interface facing the control plane first (correct on a multi-homed host).
        // But on the node that IS the control plane, its own name resolves to loopback and that
        // probe yields nothing — so fall back to the default-route interface via a reserved,
        // off-link address (RFC 5737; no packets are sent, it only selects the route).
        server_authority(server_url)
            .and_then(|r| fleet_agent::detect_primary_ipv4(&r))
            .or_else(|| fleet_agent::detect_primary_ipv4("192.0.2.1:9"))
    } else {
        fleet_agent::resolve_ipv4(advertise)
    };
    detected.unwrap_or_else(|| {
        eprintln!("warning: could not resolve --advertise {advertise:?}; using it verbatim");
        advertise.to_string()
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    // Structured logging. RUST_LOG controls levels (default info); FLEET_LOG=json emits
    // one JSON object per line (with span fields) for log aggregation, else a readable
    // console format. Spans (http.request, scheduler, agent) attach context to each line.
    let filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    let json = std::env::var("FLEET_LOG").is_ok_and(|v| v == "json");
    let sub = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false);
    if json {
        sub.json().flatten_event(true).init();
    } else {
        sub.init();
    }

    // ~/.fleet/config.toml -> environment, so client commands need no exported vars.
    // Anything already in the environment wins, so explicit overrides still work.
    fleet::config::load_into_env();

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Server {
            listen,
            data_dir,
            raft,
            raft_id,
            raft_addr,
            join,
            learner,
            token,
            token_file,
            viewer_tokens,
            ns_tokens,
            oidc_issuer,
            oidc_audiences,
            oidc_groups_claim,
            oidc_admin_groups,
            oidc_viewer_groups,
            oidc_username_claim,
            oidc_client_id,
            oidc_client_secret,
            oidc_redirect_url,
            ca,
            ca_key,
            advertise,
            tls_cert,
            tls_key,
            tls_client_ca,
            tls_client_cert,
            tls_client_key,
            dns,
            agent,
            mock_runtime,
        } => {
            let tls = match (tls_cert, tls_key) {
                (Some(cert), Some(key)) => Some(fleet_server::TlsOpts {
                    cert,
                    key,
                    client_ca: tls_client_ca,
                }),
                (None, None) => None,
                _ => anyhow::bail!("--tls-cert and --tls-key must be given together"),
            };
            // API access control: admin token (--token / $FLEET_TOKEN / --token-file)
            // + read-only viewer tokens. No tokens => open API. Nodes do not use a token:
            // each authenticates by its own client certificate (see fleet_server auth).
            let admin = token.or_else(|| {
                token_file.and_then(|p| {
                    std::fs::read_to_string(p)
                        .ok()
                        .map(|s| s.lines().next().unwrap_or("").trim().to_string())
                        .filter(|s| !s.is_empty())
                })
            });
            let has_tokens = admin.is_some() || !viewer_tokens.is_empty() || !ns_tokens.is_empty();
            let mut auth_cfg = if has_tokens {
                let mut cfg = fleet_server::AuthConfig::new(admin, viewer_tokens);
                // --ns-token <namespace>:<token> -> a tenant token scoped to that namespace.
                for spec in ns_tokens {
                    match spec.split_once(':') {
                        Some((ns, tok)) if !ns.is_empty() && !tok.is_empty() => {
                            cfg = cfg.with_ns_token(ns, tok);
                        }
                        _ => {
                            // Never log the raw value: a malformed `--ns-token` may be a
                            // bare token (no colon), and logging it would leak the credential.
                            tracing::warn!(
                                "ignoring a malformed --ns-token (expected namespace:token)"
                            )
                        }
                    }
                }
                Some(cfg)
            } else {
                None
            };
            // OIDC: trust bearer tokens from `--oidc-issuer` (the human-login path). Attaches
            // to the auth config — creating one if only OIDC (and no static tokens) is set, so
            // the API is guarded rather than open. Keys load in the background (see oidc docs).
            // A browser-login (BFF) router is built here too when its client config is present.
            let mut webauth_router: Option<axum::Router> = None;
            if let Some(issuer) = oidc_issuer {
                let issuer_for_web = issuer.clone();
                let oc = fleet_server::oidc::OidcConfig {
                    issuer,
                    audiences: oidc_audiences,
                    groups_claim: oidc_groups_claim,
                    admin_groups: oidc_admin_groups,
                    viewer_groups: oidc_viewer_groups,
                    username_claim: oidc_username_claim,
                };
                if !oc.maps_any_group() {
                    tracing::warn!(
                        "--oidc-issuer is set but no --oidc-admin-group/--oidc-viewer-group: \
                         no OIDC token can authorize until at least one group is mapped"
                    );
                }
                let verifier = fleet_server::oidc::Verifier::new(oc);
                verifier
                    .clone()
                    .spawn_refresh(std::time::Duration::from_secs(300));
                let mut cfg = auth_cfg
                    .take()
                    .unwrap_or_default()
                    .with_oidc(verifier.clone());

                // Browser login (the BFF): only when a client id + secret + redirect are all
                // present. The control plane runs the OIDC code flow at `/auth/*` and hands
                // the browser a session cookie; the same session key guards `/api/`.
                match (oidc_client_id, oidc_client_secret, oidc_redirect_url) {
                    (Some(client_id), Some(client_secret), Some(redirect_url)) => {
                        let session = fleet_server::webauth::Session::new(12 * 3600);
                        let wcfg = fleet_server::webauth::WebAuthConfig {
                            issuer: issuer_for_web,
                            client_id,
                            client_secret,
                            redirect_url,
                            ..Default::default()
                        };
                        let wa =
                            fleet_server::webauth::WebAuth::new(wcfg, verifier, session.clone());
                        webauth_router = Some(fleet_server::webauth::router(wa));
                        cfg = cfg.with_session(session);
                    }
                    (None, None, None) => {}
                    _ => tracing::warn!(
                        "browser login needs all of --oidc-client-id, --oidc-client-secret, \
                         --oidc-redirect-url; leaving the UI on paste-a-token"
                    ),
                }
                auth_cfg = Some(cfg);
            }
            // This control plane's own identity, for a node's mTLS-only endpoint. Needs
            // the CA (to trust the node's certificate) plus our own client cert/key.
            let client_tls_for_proxy = match (&ca, &tls_client_cert, &tls_client_key) {
                (Some(ca), Some(cert), Some(key)) => Some(fleet_server::proxy::ClientTls {
                    ca: ca.clone(),
                    cert: cert.clone(),
                    key: key.clone(),
                }),
                _ => None,
            };
            let holder_client_tls = client_tls_for_proxy.clone();
            // --join implies raft (you can only join a consensus group).
            let raft = raft || join.is_some();
            let mut raft_router = None;
            // Whether this node should run the (write-) controllers: only the Raft leader
            // does, so an N-node control plane does 1× the scheduling work, not N×.
            let is_leader: Arc<dyn Fn() -> bool + Send + Sync>;
            let store: Arc<dyn fleet_api::Store> = if raft {
                let advertise = raft_addr.unwrap_or_else(|| listen.clone());
                // Auto-derive a stable, unique node id from the advertised address so
                // users almost never set --raft-id (and a restart keeps the same id).
                let id = raft_id.unwrap_or_else(|| derive_raft_id(&advertise));
                let rs = fleet_server::raft::RaftStore::new(id, data_dir.clone()).await?;
                let leader_probe = rs.clone();
                is_leader = Arc::new(move || leader_probe.is_leader());
                // Enforce the control-plane client identity on /raft/* whenever mTLS is
                // configured (a client CA is set): those endpoints apply arbitrary state
                // and admit voters, so they must not be reachable unauthenticated. Without
                // mTLS there is no verified identity to check (trusted-network dev mode).
                let enforce_raft_mtls = tls.as_ref().is_some_and(|t| t.client_ca.is_some());
                raft_router = Some(fleet_server::raft::api::router(
                    rs.clone(),
                    enforce_raft_mtls,
                ));
                // Skip bootstrap/join on a restart that already has persisted state.
                if rs.raft.is_initialized().await.unwrap_or(false) {
                    tracing::info!(id, "resuming from persisted raft state");
                } else {
                    match &join {
                        None => rs.init_single(advertise).await?,
                        Some(leader) => {
                            tracing::info!(id, %leader, "joining raft cluster");
                            tokio::spawn(join_cluster(leader.clone(), id, advertise, !learner));
                        }
                    }
                }
                tracing::info!(id, "raft control plane");
                rs as Arc<dyn fleet_api::Store>
            } else if let Some(dir) = data_dir {
                std::fs::create_dir_all(&dir)?;
                tracing::info!(dir = %dir.display(), "durable store");
                is_leader = Arc::new(|| true); // single node is always "leader"
                Arc::new(fleet_api::MemoryStore::open(dir.join("store.json")))
            } else {
                is_leader = Arc::new(|| true);
                Arc::new(fleet_api::MemoryStore::new())
            };
            let liveness = fleet_server::liveness::Liveness::default();

            // Write-controllers (they mutate the store) run ONLY on the leader — a
            // supervisor starts them when this node is leader and stops them on failover,
            // so an N-node control plane does 1× the scheduling work, not N× (and
            // followers don't churn on writes they'd only forward/reject). Registering
            // custom kinds (crd) and serving DNS are local reads, so they run everywhere.
            {
                let (store, liveness, is_leader) =
                    (store.clone(), liveness.clone(), is_leader.clone());
                let secs = std::time::Duration::from_secs;
                // Cluster-wide placement policy (capacity-maximizing defaults; tune via
                // FLEET_SCHED_PACK / _BALANCE / _SPREAD). Not a per-App setting.
                let sched_cfg = fleet_server::placement::SchedulerConfig::from_env();
                tokio::spawn(async move {
                    let mut running: Vec<tokio::task::JoinHandle<()>> = Vec::new();
                    loop {
                        match (is_leader(), running.is_empty()) {
                            (true, true) => {
                                running.push(tokio::spawn(fleet_server::scheduler::run(
                                    store.clone(),
                                    liveness.clone(),
                                    secs(5),
                                    sched_cfg,
                                )));
                                running.push(tokio::spawn(fleet_server::network::run(
                                    store.clone(),
                                    secs(5),
                                )));
                                running.push(tokio::spawn(fleet_server::service::run(
                                    store.clone(),
                                    liveness.clone(),
                                    secs(5),
                                )));
                                running.push(tokio::spawn(fleet_server::volume::run(
                                    store.clone(),
                                    secs(5),
                                )));
                                // Keeps each Secret wrapped for enough live nodes that a
                                // reader can always be served. Leader-gated like the rest:
                                // re-wrapping from several control planes at once would
                                // just contend on the same objects.
                                running.push(tokio::spawn(fleet_server::holder::run(
                                    fleet_server::proxy::ProxyState {
                                        store: store.clone(),
                                        client_tls: holder_client_tls.clone(),
                                        liveness: liveness.clone(),
                                    },
                                    liveness.clone(),
                                    secs(10),
                                )));
                                running.push(tokio::spawn(fleet_server::namespace::run(
                                    store.clone(),
                                    secs(10),
                                )));
                                running.push(tokio::spawn(fleet_server::subnet::run(
                                    store.clone(),
                                    secs(10),
                                )));
                                running.push(tokio::spawn(fleet_server::events::sweep(
                                    store.clone(),
                                    secs(3600),
                                    secs(300),
                                )));
                                tracing::info!("leader: controllers started");
                            }
                            (false, false) => {
                                for h in running.drain(..) {
                                    h.abort();
                                }
                                tracing::info!("not leader: controllers stopped");
                            }
                            _ => {}
                        }
                        tokio::time::sleep(secs(1)).await;
                    }
                });
            }
            // Register custom kinds from ResourceDefinitions (local registry — all nodes).
            tokio::spawn(fleet_server::crd::run(
                store.clone(),
                std::time::Duration::from_secs(5),
            ));
            // Optional cluster DNS (*.fleet -> service endpoints).
            if let Some(dns_addr) = dns {
                let s = store.clone();
                tokio::spawn(async move {
                    if let Err(e) = fleet_server::dns::serve(s, &dns_addr).await {
                        tracing::error!("cluster DNS: {e:#}");
                    }
                });
            }
            if agent {
                // Single-machine dev: an in-process agent for a node named "local".
                // Serve this node's logs on an ephemeral port + advertise it, so
                // `fleet logs` works against a single-machine `fleet server --agent`.
                let dsbx_root = std::env::var("DSBX_ROOT")
                    .map(std::path::PathBuf::from)
                    .unwrap_or_else(|_| {
                        std::path::PathBuf::from(
                            std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()),
                        )
                        .join(".dsbx")
                    });
                let sandbox_count = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
                let log_port =
                    // In-process dev agent: same machine, no network hop, no cert needed
                    // (see serve_logs docs).
                    fleet_agent::serve_logs(
                        dsbx_root,
                        "local".to_string(),
                        sandbox_count,
                        None,
                        None,
                        Some(store.clone()),
                    )
                    .await?;
                let address = format!("http://127.0.0.1:{log_port}");
                // Upsert the node so a restart refreshes the log-server address (the port
                // is ephemeral; a stale one from a previous run breaks `fleet logs`).
                match store.get("Node", "default", "local").await {
                    Ok(mut node) => {
                        node.status["ready"] = serde_json::json!(true);
                        node.status["address"] = serde_json::json!(address);
                        node.status["heartbeat"] = serde_json::json!(fleet_agent::now_secs());
                        let _ = store.update(node).await;
                    }
                    Err(_) => {
                        let mut node = fleet_api::Object::new("Node", "local");
                        node.status = serde_json::json!({
                            "ready": true, "sandbox_count": 0,
                            "heartbeat": fleet_agent::now_secs(), "address": address,
                        });
                        let _ = store.create(node).await;
                    }
                }
                let rt: Arc<dyn fleet_agent::Runtime> = if mock_runtime {
                    Arc::new(fleet_agent::MockRuntime::default())
                } else {
                    Arc::new(fleet_agent::KegRuntime::default())
                };
                // In-process agent records liveness directly into the shared tracker.
                let live = liveness.clone();
                let hb: fleet_agent::Heartbeat =
                    std::sync::Arc::new(move |b: fleet_agent::Beat| {
                        live.record_report(
                            &b.node,
                            fleet_server::liveness::Report {
                                sandbox_count: b.sandbox_count,
                                sandbox_ips: b.sandbox_ips,
                                ready: b.ready.into_iter().collect(),
                                // The in-process dev agent's sampler and the control
                                // plane's wire type are the same shape; convert rather
                                // than couple the crates.
                                usage: b
                                    .usage
                                    .into_iter()
                                    .map(|(k, u)| {
                                        (
                                            k,
                                            fleet_server::liveness::SandboxUsage {
                                                cpu_percent: u.cpu_percent,
                                                memory_bytes: u.memory_bytes,
                                                processes: u.processes,
                                            },
                                        )
                                    })
                                    .collect(),
                                updated: b.updated,
                                stale: b.stale,
                            },
                        )
                    });
                tokio::spawn(fleet_agent::run(
                    store.clone(),
                    rt,
                    "local".to_string(),
                    std::time::Duration::from_secs(2),
                    hb,
                    // In-process dev agent: honour $FLEET_HOST_PATH_ALLOW, nothing more.
                    fleet_agent::HostPathPolicy::new([]),
                    None,
                ));
            }
            let scheme = if tls.is_some() { "https" } else { "http" };
            // logs/exec as apiserver subresources: clients only ever talk to the CP, which
            // authenticates them and proxies to the node (mTLS for a real node; the node
            // token for the loopback-only in-process dev agent — see proxy.rs).
            let mut extra = Some(match raft_router {
                Some(r) => r.merge(fleet_server::proxy::router(
                    fleet_server::proxy::ProxyState {
                        store: store.clone(),
                        client_tls: client_tls_for_proxy.clone(),
                        liveness: liveness.clone(),
                    },
                )),
                None => fleet_server::proxy::router(fleet_server::proxy::ProxyState {
                    store: store.clone(),
                    client_tls: client_tls_for_proxy.clone(),
                    liveness: liveness.clone(),
                }),
            });
            if let Some(ca_path) = &ca {
                let ca_pem = std::fs::read_to_string(ca_path)
                    .with_context(|| format!("reading --ca {}", ca_path.display()))?;
                let info = fleet_server::bootstrap::BootstrapInfo {
                    ca_pem,
                    server: advertise
                        .clone()
                        .unwrap_or_else(|| format!("{scheme}://{listen}")),
                };
                let br = fleet_server::bootstrap::router(info);
                extra = Some(match extra {
                    Some(r) => r.merge(br),
                    None => br,
                });
                tracing::info!("serving GET /bootstrap (CA pinning for joins)");
                // With the CA key we can also issue per-node identities, and mint the join
                // tickets that authorize obtaining one (see fleet_server::jointicket).
                if let Some(key) = &ca_key {
                    let cr = fleet_server::csr::router(fleet_server::csr::SignerState {
                        ca_pem: ca_path.clone(),
                        ca_key_pem: key.clone(),
                        store: store.clone(),
                    });
                    let jt = fleet_server::jointicket::router(store.clone());
                    extra = Some(match extra {
                        Some(r) => r.merge(cr).merge(jt),
                        None => cr.merge(jt),
                    });
                    tracing::info!(
                        days = fleet_server::tls::NODE_CERT_DAYS,
                        "serving POST /api/v1/csr + /api/v1/join-tickets (per-node identity)"
                    );
                }
            }
            // Browser login (the BFF), if configured — serves `/auth/*`.
            if let Some(wa) = webauth_router {
                extra = Some(match extra {
                    Some(r) => r.merge(wa),
                    None => wa,
                });
                tracing::info!("serving /auth/* (browser OIDC login -> session cookie)");
            }
            print_join_hints(&format!("{scheme}://{listen}"), raft);
            fleet_server::serve_with(&listen, store, extra, auth_cfg, tls, liveness).await?;
        }
        Cmd::Agent {
            node,
            advertise,
            dns,
            overlay,
            resync,
            mock_runtime,
            host_path_allow,
        } => {
            let name = node.unwrap_or_else(default_node_name);
            // Resolve --advertise to this node's current IP, so a DHCP change (e.g. across a
            // reboot) self-heals instead of leaving a stale IP baked in the launchd plist:
            // "auto" detects the interface facing the control plane, a hostname is resolved, a
            // literal IP is kept as-is. The overlay endpoint must be an IP — peers parse it as a
            // SocketAddr — so this always yields a concrete address.
            let advertise = resolve_advertise(&advertise, &cli.server);
            // Point sandboxes' *.fleet lookups at the cluster DNS (root; no-op otherwise).
            // install_resolver resolves a hostname target itself, so --dns may name the DNS node.
            if let Some(d) = &dns {
                fleet_agent::install_resolver(d);
            }
            // Serve this node's logs on an ephemeral port + advertise the address.
            let dsbx_root = std::env::var("DSBX_ROOT")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|_| {
                    std::path::PathBuf::from(
                        std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()),
                    )
                    .join(".dsbx")
                });
            let sandbox_count = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            // This node's endpoint (logs/exec) is reachable on the network, and /exec runs
            // commands inside sandboxes — so it requires our own certificate (see
            // fleet::nodecert) and is served over mandatory mTLS verified against the
            // cluster CA. There is no shared-token fallback: a node without one refuses to
            // start rather than opening an unauthenticated port on the network (see
            // fleet-agent's logserver module docs). `fleet bootstrap agent` is what issues
            // this certificate as part of joining.
            let node_tls = match (
                std::env::var_os("FLEET_CLIENT_CERT"),
                std::env::var_os("FLEET_CLIENT_KEY"),
                std::env::var_os("FLEET_CA"),
            ) {
                (Some(cert), Some(key), Some(ca)) => {
                    let (cert, key, ca) = (
                        std::path::PathBuf::from(cert),
                        std::path::PathBuf::from(key),
                        std::path::PathBuf::from(ca),
                    );
                    if !(cert.exists() && key.exists() && ca.exists()) {
                        anyhow::bail!(
                            "FLEET_CLIENT_CERT/FLEET_CLIENT_KEY/FLEET_CA are set but one of \
                             those files is missing — this node needs its own certificate to \
                             run; rejoin with `fleet bootstrap agent`"
                        );
                    }
                    fleet_agent::NodeTls { cert, key, ca }
                }
                _ => anyhow::bail!(
                    "this node has no certificate (FLEET_CLIENT_CERT/_KEY/FLEET_CA are not \
                     set) — join with `fleet bootstrap agent`, which issues one as part of \
                     joining. There is no unauthenticated fallback for a networked node."
                ),
            };
            // This node's secrets key, for serving `/rewrap`. A node without one (no
            // Secure Enclave, or `fleet-sekeyd` not installed) still runs everything else;
            // it just can't hold or re-wrap secrets, which is better than refusing to start.
            let secrets_key: Option<std::sync::Arc<dyn fleet_agent::sekey::SecretsKey>> =
                match fleet_agent::sekey::EnclaveKey::load_or_create(
                    &fleet_agent::sekey::default_key_path(),
                ) {
                    Ok(k) => Some(std::sync::Arc::new(k)),
                    Err(e) => {
                        tracing::warn!(error = %e, "no secrets key on this node — it cannot \
                             hold or receive Secrets (is fleet-sekeyd installed?)");
                        None
                    }
                };
            let port = fleet_agent::serve_logs(
                dsbx_root,
                name.clone(),
                sandbox_count.clone(),
                Some(node_tls),
                secrets_key.clone(),
                // So `/rewrap` can check that a target key was actually published by a
                // Node or Trustee, rather than trusting whatever the caller supplies.
                Some(
                    std::sync::Arc::new(fleet_agent::RemoteStore::new(&cli.server))
                        as std::sync::Arc<dyn fleet_api::Store>,
                ),
            )
            .await?;
            // Advertise the log endpoint by this node's *name*, not `--advertise`: the
            // control plane reaches it over mTLS, and the only host the node's certificate
            // is valid for is its own name (the SAN `sign_node_csr` assigns). Dialing any
            // other host — including the `--advertise` overlay IP — would fail server-cert
            // verification. So the node must be reachable from the control plane by its
            // name; name it by an IP if its hostname doesn't resolve there. (`--advertise`
            // stays the node's reachable IP for overlay peering, a separate concern.)
            fleet_agent::register_node(
                &cli.server,
                &name,
                &format!("https://{name}:{port}"),
                secrets_key
                    .as_ref()
                    .and_then(|k| k.public_key().ok())
                    .as_deref(),
            )?;
            let store: Arc<dyn fleet_api::Store> =
                Arc::new(fleet_agent::RemoteStore::new(&cli.server));
            // Run ingress gateways (north-south TCP proxy per Ingress).
            tokio::spawn(fleet_agent::ingress::run(
                store.clone(),
                name.clone(),
                std::time::Duration::from_secs(5),
            ));
            // Join the cross-node overlay (utun + UDP + peer sync) if requested.
            if overlay {
                tokio::spawn(fleet_agent::overlay::run_overlay(
                    store.clone(),
                    name.clone(),
                    advertise.clone(),
                ));
            }
            let rt: Arc<dyn fleet_agent::Runtime> = if mock_runtime {
                Arc::new(fleet_agent::MockRuntime::default())
            } else {
                Arc::new(fleet_agent::KegRuntime::default())
            };
            // Report liveness to the control plane's in-memory /heartbeat (never the
            // durable store), so a fleet of nodes doesn't flood it with writes.
            let hb_agent = fleet_api::client::build_agent();
            let hb_server = cli.server.trim_end_matches('/').to_string();
            let hb: fleet_agent::Heartbeat = std::sync::Arc::new(move |b: fleet_agent::Beat| {
                sandbox_count.store(b.sandbox_count, std::sync::atomic::Ordering::Relaxed);
                let _ =
                    hb_agent
                        .post(&format!("{hb_server}/heartbeat"))
                        .send_json(serde_json::json!({
                            "node": b.node,
                            "sandbox_count": b.sandbox_count,
                            "sandbox_ips": b.sandbox_ips,
                            "ready": b.ready,
                            // What each sandbox is actually using. An older control plane
                            // ignores the field; a newer one reports it.
                            "usage": b.usage,
                            // Which replicas are on the current spec and which are not —
                            // the input to the control plane's rolling-update budget.
                            "updated": b.updated,
                            "stale": b.stale,
                        }));
            });
            tracing::info!(node = %name, server = %cli.server, "node agent starting");
            // Keep our identity fresh — a short-lived certificate is only better than a
            // token if something renews it. Only for the certificate the bootstrap
            // installed: one pointed elsewhere is externally managed, and renewing it
            // would mean overwriting a file whose lifecycle isn't ours.
            let ours = std::env::var_os("FLEET_CLIENT_CERT").is_some_and(|p| {
                std::path::Path::new(&p) == fleet::nodecert::cert_path(fleet::bootstrap::VAR)
            });
            if ours {
                tokio::spawn(fleet::nodecert::renew_forever(
                    fleet::nodecert::env_agent(),
                    cli.server.clone(),
                    name.clone(),
                    fleet::bootstrap::VAR.to_string(),
                ));
            }
            fleet_agent::run(
                store,
                rt,
                name,
                std::time::Duration::from_secs(resync),
                hb,
                fleet_agent::HostPathPolicy::new(host_path_allow),
                secrets_key
                    .clone()
                    .map(|k| (k, fleet_agent::RemoteStore::new(&cli.server))),
            )
            .await;
            if dns.is_some() {
                fleet_agent::remove_resolver(); // run() returns on SIGTERM
            }
        }
        // Client commands (synchronous REST over the apiserver).
        Cmd::Secret { action } => match action {
            SecretAction::Create {
                name,
                from_literal,
                from_file,
            } => {
                let mut values: Vec<(String, Vec<u8>)> = Vec::new();
                for kv in from_literal {
                    let (k, v) = kv.split_once('=').ok_or_else(|| {
                        anyhow::anyhow!("--from-literal wants KEY=VALUE, got {kv:?}")
                    })?;
                    values.push((k.to_string(), v.as_bytes().to_vec()));
                }
                for kp in from_file {
                    let (k, p) = kp
                        .split_once('=')
                        .ok_or_else(|| anyhow::anyhow!("--from-file wants KEY=PATH, got {kp:?}"))?;
                    values.push((k.to_string(), std::fs::read(p)?));
                }
                if values.is_empty() {
                    anyhow::bail!(
                        "no values: pass --from-literal KEY=VALUE or --from-file KEY=PATH"
                    );
                }
                Client::new(&cli.server).create_secret(&cli.namespace, &name, values)?;
            }
        },
        Cmd::Trustee { action } => match action {
            TrusteeAction::Enroll { name, description } => {
                // The key is generated HERE and stays in this machine's Secure Enclave;
                // only the public half is ever sent. That is what makes a trustee a
                // device rather than a credential someone could copy.
                let dir = fleet_agent::sekey::default_key_path()
                    .parent()
                    .unwrap_or(std::path::Path::new("/var/lib/fleet"))
                    .join("trustee");
                let key = fleet_agent::sekey::EnclaveKey::load_or_create(
                    &dir.join(format!("{name}.key")),
                )
                .context(
                    "generating this device's Secure Enclave key (is fleet-sekeyd installed?)",
                )?;
                let pubk = {
                    use fleet_agent::sekey::SecretsKey;
                    key.public_key()?
                };
                println!("enrolling {name}: re-wrapping every Secret for it — this is one");
                println!("Enclave operation per secret (~4.4ms each), so it can take minutes.");
                Client::new(&cli.server).enroll_trustee(&name, &pubk, description.as_deref())?;
            }
            TrusteeAction::Reseed {
                name,
                holders,
                dry_run,
            } => {
                // Load, never create: `load_or_create` would silently mint a FRESH key for
                // a name that has no key on this device, and reseeding with it would wrap
                // every secret to a key that can open none of them — the failure would
                // surface as unreadable secrets on the new nodes, long after the operator
                // was told the recovery succeeded.
                let path = fleet_agent::sekey::default_key_path()
                    .parent()
                    .unwrap_or(std::path::Path::new("/var/lib/fleet"))
                    .join("trustee")
                    .join(format!("{name}.key"));
                anyhow::ensure!(
                    path.exists(),
                    "no trustee key for {name:?} on this device ({}). Reseeding needs the \
                     device that enrolled as that trustee — its private key never left it.",
                    path.display()
                );
                let key = fleet_agent::sekey::EnclaveKey::load_or_create(&path)
                    .context("loading this device's trustee key (is fleet-sekeyd installed?)")?;
                println!(
                    "re-wrapping from {name}: one Enclave operation per secret per node \
                     (~4.4ms each, serialized), so this can take minutes."
                );
                Client::new(&cli.server).reseed_secrets(&name, &key, holders, dry_run)?;
            }
        },
        Cmd::Snapshot { out } => Client::new(&cli.server).snapshot(&out)?,
        Cmd::Restore {
            file,
            dry_run,
            with_trustees,
            migrate,
        } => Client::new(&cli.server).restore(&file, dry_run, with_trustees, migrate)?,
        Cmd::Get { kind, name } => {
            Client::new(&cli.server).get(&kind, name.as_deref(), &cli.namespace)?
        }
        Cmd::Apply { file } => {
            let text = std::fs::read_to_string(&file)
                .map_err(|e| anyhow::anyhow!("reading {}: {e}", file.display()))?;
            let client = Client::new(&cli.server);
            // A file may hold several `---`-separated resources; apply each. A
            // ResourceDefinition earlier in the file registers a kind used later, so we
            // wait for the server to pick it up before continuing.
            for mut obj in parse_manifests(&text)? {
                if obj.metadata.namespace == fleet_api::DEFAULT_NAMESPACE
                    && cli.namespace != "default"
                {
                    obj.metadata.namespace = cli.namespace.clone();
                }
                let new_plural = (obj.kind == "ResourceDefinition")
                    .then(|| {
                        obj.spec
                            .get("plural")
                            .and_then(|v| v.as_str())
                            .map(String::from)
                    })
                    .flatten();
                client.apply(obj)?;
                if let Some(plural) = new_plural {
                    client.await_kind(&plural);
                }
            }
        }
        Cmd::Logs { app } => Client::new(&cli.server).logs(&app, &cli.namespace)?,
        Cmd::Bootstrap { action } => match action {
            BootstrapAction::Server { advertise, listen } => {
                let port = listen
                    .rsplit(':')
                    .next()
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(7070);
                let t = fleet::bootstrap::server(&advertise, &listen, port)?;
                let url = format!("https://{advertise}:{port}");
                println!("control plane running under launchd at {url}");
                println!("  root   {}   (0700, root-only)", fleet::bootstrap::VAR);
                println!("  pki    {}/pki", fleet::bootstrap::VAR);
                println!(
                    "  tokens {}/tokens.toml   (0600, root-only)\n",
                    fleet::bootstrap::VAR
                );
                println!("Join a node (including this machine) in two steps — the second");
                println!("one's ticket is single-use and names one specific node:");
                println!(
                    "  1. fleet --server {url} --token {} join-ticket --node <name>",
                    t.admin
                );
                println!(
                    "  2. sudo fleet bootstrap agent --server {url} --token {} \\\n         --node <name> --join-ticket <ticket-from-step-1>\n",
                    t.node
                );
                println!("Point your laptop at it with:");
                println!("  fleet config fetch --server {url} --token {}", t.admin);
            }
            BootstrapAction::Agent {
                server,
                token,
                join_ticket,
                node,
                advertise,
                resync,
                host_path_allow,
                overlay,
                dns,
            } => {
                let host = advertise.unwrap_or_else(default_node_name);
                fleet::bootstrap::agent(
                    &server,
                    &token,
                    &join_ticket,
                    node.as_deref(),
                    &host,
                    &fleet::bootstrap::AgentOpts {
                        resync,
                        host_path_allow: &host_path_allow,
                        overlay,
                        dns: dns.as_deref(),
                    },
                )?;
                println!("node agent running under launchd, joined to {server}");
                println!(
                    "  ca   {}/ca.pem   (pinned via the token's fingerprint)",
                    fleet::bootstrap::VAR
                );
                println!("  logs /var/log/dev.dsbx.fleet-agent.log");
            }
        },
        Cmd::Config { action } => match action {
            ConfigAction::Fetch { server, token } => {
                let c = fleet::config::fetch(&server, &token)?;
                println!("verified {}'s CA and saved config", c.server);
                println!("  config {}", fleet::config::path().display());
                if let Some(ca) = &c.ca {
                    println!("  ca     {}", ca.display());
                }
                println!("\n`fleet get nodes` should now work with no environment variables.");
            }
            ConfigAction::Show => match fleet::config::Config::load() {
                Some(c) => {
                    println!("config {}", fleet::config::path().display());
                    println!("  server {}", c.server);
                    println!("  token  {}", redact(&c.token));
                    println!(
                        "  ca     {}",
                        c.ca.map(|p| p.display().to_string())
                            .unwrap_or_else(|| "(none)".into())
                    );
                }
                None => {
                    println!("no config at {}", fleet::config::path().display());
                    println!("get one with: fleet config fetch --server <url> --token <token>");
                }
            },
        },
        Cmd::Login {
            issuer,
            client_id,
            scopes,
        } => {
            fleet::login::run(issuer, client_id, &scopes)?;
        }
        Cmd::Version => {
            println!("fleet {}   (client)", env!("CARGO_PKG_VERSION"));
            // The node agent runs workloads via dsbx; show its version too (best-effort —
            // a remote CLI-only host may not have dsbx installed).
            let dsbx = keg::runtime::locate_dsbx();
            match std::process::Command::new(&dsbx).arg("--version").output() {
                Ok(o) if o.status.success() => {
                    println!("{}   (runtime)", String::from_utf8_lossy(&o.stdout).trim())
                }
                _ => println!("dsbx (not found at {})", dsbx.display()),
            }
            // ...and the cluster we're pointed at, if there is one. Skew between the client
            // and the control plane is exactly what this is for, so call it out.
            match Client::new(&cli.server).server_version() {
                Some(v) => {
                    println!("fleet {v}   (control plane at {})", cli.server);
                    if v != env!("CARGO_PKG_VERSION") {
                        println!(
                            "\nwarning: client {} != control plane {v} — version skew",
                            env!("CARGO_PKG_VERSION")
                        );
                    }
                }
                None => println!("(no control plane reached at {})", cli.server),
            }
        }
        Cmd::Exec { app, command } => {
            Client::new(&cli.server).exec(&app, &command, &cli.namespace)?
        }
        Cmd::Describe { kind, name } => {
            Client::new(&cli.server).describe(&kind, &name, &cli.namespace)?
        }
        Cmd::Delete { kind, name } => {
            Client::new(&cli.server).delete(&kind, &name, &cli.namespace)?
        }
        Cmd::Scale { app, replicas } => {
            Client::new(&cli.server).scale(&app, replicas, &cli.namespace)?
        }
        Cmd::Rollout { action } => {
            let c = Client::new(&cli.server);
            match action {
                RolloutAction::Status { app } => c.rollout_status(&app, &cli.namespace)?,
                RolloutAction::Promote { app } => c.set_canary(&app, 100, &cli.namespace)?,
                RolloutAction::Pause { app } => c.set_canary(&app, 0, &cli.namespace)?,
            }
        }
        Cmd::Cordon { node } => {
            Client::new(&cli.server).cordon(&node, true, false)?;
            println!("node/{node} cordoned (no new replicas; existing kept)");
        }
        Cmd::Uncordon { node } => {
            Client::new(&cli.server).cordon(&node, false, false)?;
            println!("node/{node} uncordoned");
        }
        Cmd::Drain { node, force } => {
            // Draining is the realistic way to lose every holder of a Secret: an operator
            // decommissioning machines faster than the holder controller can re-seed. A
            // Secret with no live holder left is recoverable only from a trustee, so say
            // so before it happens rather than after.
            let c = Client::new(&cli.server);
            let risky = c.secrets_losing_last_holder(&node)?;
            if !risky.is_empty() && !force {
                eprintln!(
                    "refusing to drain node/{node}: it holds the last live copy of {} secret(s):",
                    risky.len()
                );
                for (ns, name) in &risky {
                    eprintln!("  {ns}/{name}");
                }
                eprintln!(
                    "\nAnother node must hold them first — the holder controller re-seeds \
                     automatically, so retrying shortly usually suffices. Losing the last \
                     holder leaves the secret recoverable only from a trustee.\n\
                     Use --force to drain anyway."
                );
                std::process::exit(1);
            }
            if !risky.is_empty() {
                eprintln!(
                    "WARNING: draining anyway; {} secret(s) will have no live holder",
                    risky.len()
                );
            }
            c.cordon(&node, true, true)?;
            println!("node/{node} draining (replicas rescheduling elsewhere)");
        }
        Cmd::JoinTicket { node, ttl_secs } => {
            Client::new(&cli.server).mint_join_ticket(&node, ttl_secs)?
        }
        Cmd::GenCerts { dir, sans } => {
            fleet_server::tls::gen_certs(&dir, &sans)?;
            println!("wrote CA + server + client certs to {}", dir.display());
            println!(
                "  server: fleet server --tls-cert {0}/server.pem --tls-key {0}/server-key.pem",
                dir.display()
            );
            println!(
                "  mTLS:   add --tls-client-ca {}/ca.pem (clients present client.pem)",
                dir.display()
            );
        }
        Cmd::Raft { action } => {
            let c = Client::new(&cli.server);
            match action {
                None => c.raft_status()?,
                Some(RaftAction::Remove { id }) => c.raft_remove(id)?,
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_authority_strips_scheme_and_path() {
        assert_eq!(
            server_authority("https://node-a.local:7070/x").as_deref(),
            Some("node-a.local:7070")
        );
        assert_eq!(
            server_authority("http://10.0.0.1:8080").as_deref(),
            Some("10.0.0.1:8080")
        );
        assert_eq!(server_authority("host:1").as_deref(), Some("host:1"));
        assert_eq!(server_authority(""), None);
    }

    #[test]
    fn resolve_advertise_keeps_a_literal_ip() {
        // A literal IPv4 is authoritative — passes through unchanged, no lookup, no auto-detect.
        assert_eq!(
            resolve_advertise("192.168.1.5", "https://cp.local:7070"),
            "192.168.1.5"
        );
    }
}
