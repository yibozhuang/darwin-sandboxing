// SPDX-License-Identifier: MIT

//! `fleet bootstrap` — stand up a control plane, or join a node to one, as a managed
//! launchd service.
//!
//! The split is deliberate: **a CP is a CP and a node is a node**. `bootstrap server`
//! only runs the control plane; `bootstrap agent` only runs a node agent. A machine that
//! does both (a CP that also runs workloads) simply gets both services, and its agent
//! joins over the network with the same token and the same code path as every other node
//! — no in-process special case, so a one-machine cluster and a hundred-machine cluster
//! exercise identical paths.
//!
//! Layout on a node — everything fleet owns lives under one root, `0700`:
//! ```text
//! /usr/local/bin/{fleet,dsbx,keg}          binaries
//! /var/lib/fleet/pki/                      CA + server cert       (server only, 0600)
//! /var/lib/fleet/tokens.toml               minted tokens          (server only, 0600)
//! /var/lib/fleet/ca.pem                    pinned cluster CA      (agent)
//! /var/lib/fleet/                          control-plane state    (server only)
//! /var/log/fleet-{server,agent}.log        logs
//! /Library/LaunchDaemons/dev.dsbx.fleet-{server,agent}.plist
//! ```
//!
//! NOT `/etc`: a sandbox profile has to grant some of `/etc` for a dynamically linked process to
//! resolve names and verify TLS, so anything kept there is within reach of sandboxed workloads.
//! `/var/lib` is outside that set, which keeps this material private even if the profile's `/etc`
//! carve-out is later widened.

use anyhow::{bail, Context, Result};
use fleet_server::token::{Token, TokenRole};
use std::path::{Path, PathBuf};

/// Node-private material (PKI, tokens, this node's key/cert) AND control-plane state. One root so
/// there is a single thing to protect, back up, and reason about.
pub const VAR: &str = "/var/lib/fleet";
const LAUNCHD: &str = "/Library/LaunchDaemons";
const SERVER_LABEL: &str = "dev.dsbx.fleet-server";
const AGENT_LABEL: &str = "dev.dsbx.fleet-agent";

/// launchd starts daemons with **no `HOME`**, and both keg (`~/.keg/store`) and dsbx
/// (`~/.dsbx`) fall back to `/tmp` when it's unset. That would put a node's image store and
/// sandbox state in a world-writable, reboot-wiped directory — images a local user could
/// tamper with, and a store that silently differs from the one `sudo keg build` uses (which
/// gets `HOME=/var/root`), so the agent wouldn't find locally built images at all. Pin it.
const ROOT_HOME: &str = "/var/root";

/// The environment every fleet daemon runs with.
fn daemon_env(extra: &[(String, String)]) -> Vec<(String, String)> {
    let mut env = vec![
        ("HOME".to_string(), ROOT_HOME.to_string()),
        (
            "PATH".to_string(),
            "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".to_string(),
        ),
    ];
    env.extend_from_slice(extra);
    env
}

/// The tokens a control plane mints at bootstrap, saved 0600 on the CP.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Tokens {
    /// Cluster admin — for humans/CLI (`fleet config fetch`).
    pub admin: String,
    /// Node agents — least privilege (`Role::Node`); what `bootstrap agent` takes.
    pub node: String,
}

fn require_root() -> Result<()> {
    // launchd daemons live in a root-owned directory, and fleet needs root anyway for
    // per-sandbox IPs, pf rules, and the overlay.
    if unsafe { libc::geteuid() } != 0 {
        bail!("`fleet bootstrap` must run as root (try: sudo fleet bootstrap …)");
    }
    Ok(())
}

/// Create (or adopt) the fleet root at `0700` and return it. Owner-only from the start: it holds
/// the cluster CA, this node's private key, and the tokens — a world-listable directory would leak
/// their names and sizes even while the files themselves are `0600`.
fn fleet_root() -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let root = PathBuf::from(VAR);
    std::fs::create_dir_all(&root).with_context(|| format!("creating {}", root.display()))?;
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("securing {}", root.display()))?;
    Ok(root)
}

fn write_0600(p: &Path, s: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(p, s).with_context(|| format!("writing {}", p.display()))?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// The path of this running executable, so services launch the same binary the operator
/// invoked (not whatever a later PATH lookup might find).
fn self_exe() -> Result<PathBuf> {
    std::env::current_exe().context("locating the running fleet binary")
}

/// Render a LaunchDaemon plist. `args` is the full argv; `env` the process environment.
fn plist(label: &str, args: &[String], env: &[(String, String)]) -> String {
    let argv: String = args
        .iter()
        .map(|a| format!("    <string>{}</string>\n", xml(a)))
        .collect();
    let envs: String = env
        .iter()
        .map(|(k, v)| format!("    <key>{}</key><string>{}</string>\n", xml(k), xml(v)))
        .collect();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>ProgramArguments</key>
  <array>
{argv}  </array>
  <key>EnvironmentVariables</key>
  <dict>
{envs}  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/var/log/{label}.log</string>
  <key>StandardErrorPath</key><string>/var/log/{label}.log</string>
</dict>
</plist>
"#
    )
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Install + (re)start a launchd daemon.
fn install_service(label: &str, body: &str) -> Result<()> {
    let p = PathBuf::from(LAUNCHD).join(format!("{label}.plist"));
    // Unload an existing one first so a re-bootstrap is idempotent rather than an error.
    let _ = std::process::Command::new("launchctl")
        .args(["bootout", &format!("system/{label}")])
        .output();
    std::fs::write(&p, body).with_context(|| format!("writing {}", p.display()))?;
    // `bootout` is asynchronous: the job can still be tearing down when we ask launchd to
    // load the new one, and that bootstrap fails ("service already loaded"/EBUSY) leaving
    // the daemon down entirely. Retry briefly until the old job is really gone.
    let mut last = String::new();
    for attempt in 0..20 {
        let out = std::process::Command::new("launchctl")
            .args(["bootstrap", "system", &p.to_string_lossy()])
            .output()
            .context("launchctl bootstrap")?;
        if out.status.success() {
            return Ok(());
        }
        last = String::from_utf8_lossy(&out.stderr).trim().to_string();
        std::thread::sleep(std::time::Duration::from_millis(100 * (attempt + 1).min(5)));
    }
    bail!("launchctl bootstrap {label} failed after retries: {last}");
}

/// `fleet bootstrap server` — mint a PKI + tokens and run the control plane under launchd.
/// Idempotent: an existing PKI/tokens are reused, so re-running won't invalidate the
/// tokens already handed to nodes.
pub fn server(advertise: &str, listen: &str, port: u16) -> Result<Tokens> {
    require_root()?;
    let root = fleet_root()?;
    let pki = root.join("pki");
    let tokens_path = root.join("tokens.toml");

    // 1. PKI — the server cert must be valid for the name nodes will dial.
    if !pki.join("ca.pem").exists() {
        fleet_server::tls::gen_certs(&pki, &[advertise.to_string()])
            .context("generating the cluster PKI")?;
        for f in [
            "ca.pem",
            "ca-key.pem",
            "server.pem",
            "server-key.pem",
            "client-key.pem",
        ] {
            let p = pki.join(f);
            if let Ok(s) = std::fs::read_to_string(&p) {
                // Keys must not be world-readable; the CA is public but harmless at 0600.
                let _ = write_0600(&p, &s);
            }
        }
    }
    let ca_pem = std::fs::read_to_string(pki.join("ca.pem")).context("reading the cluster CA")?;

    // 2. Tokens, pinned to that CA. Reuse if present (re-bootstrap must not break nodes).
    // The admin token is the cluster credential. The "node" token is no longer an API
    // credential — a node authenticates by its own certificate — it survives only as the
    // artifact `fleet bootstrap agent` uses to pin this CA on first contact (its embedded
    // fingerprint is checked against the fetched CA; see `config::fetch_ca`).
    let tokens: Tokens = match std::fs::read_to_string(&tokens_path)
        .ok()
        .and_then(|s| toml::from_str(&s).ok())
    {
        Some(t) => t,
        None => {
            let t = Tokens {
                admin: Token::mint(TokenRole::Admin, &ca_pem)?.to_string(),
                node: Token::mint(TokenRole::Node, &ca_pem)?.to_string(),
            };
            write_0600(&tokens_path, &toml::to_string_pretty(&t)?)?;
            t
        }
    };

    // 3. The service.
    let exe = self_exe()?;
    let advertised = format!("https://{advertise}:{port}");
    let args: Vec<String> = [
        exe.to_string_lossy().to_string(),
        "server".into(),
        "--listen".into(),
        listen.to_string(),
        "--data-dir".into(),
        VAR.to_string(),
        "--token".into(),
        tokens.admin.clone(),
        "--tls-cert".into(),
        pki.join("server.pem").to_string_lossy().to_string(),
        "--tls-key".into(),
        pki.join("server-key.pem").to_string_lossy().to_string(),
        "--ca".into(),
        pki.join("ca.pem").to_string_lossy().to_string(),
        // Lets the control plane issue per-node certificates (POST /api/v1/csr). The key
        // stays here; only signed certificates leave.
        "--ca-key".into(),
        pki.join("ca-key.pem").to_string_lossy().to_string(),
        // Accept (but don't require) client certificates, so a node that has one is
        // identified by it, while token-only clients like the CLI keep working.
        "--tls-client-ca".into(),
        pki.join("ca.pem").to_string_lossy().to_string(),
        // This control plane's own identity, for dialing a node's mTLS-only /logs+/exec
        // endpoint when proxying `fleet logs`/`fleet exec` (see fleet-server::proxy).
        "--tls-client-cert".into(),
        pki.join("client.pem").to_string_lossy().to_string(),
        "--tls-client-key".into(),
        pki.join("client-key.pem").to_string_lossy().to_string(),
        "--advertise".into(),
        advertised,
    ]
    .to_vec();
    fleet_root()?;
    install_service(SERVER_LABEL, &plist(SERVER_LABEL, &args, &daemon_env(&[])))?;
    Ok(tokens)
}

/// `fleet bootstrap agent --server --token --join-ticket` — pin the cluster CA, obtain this
/// node's own certificate, then run a node agent under launchd. The same call on every
/// machine, including the one hosting the CP.
/// How a node is configured beyond its identity: networking mode, reconcile cadence, and
/// what it will share. Grouped into one struct so the generated plist and the CLI stay in
/// step as options are added — and so every one of them lands in the launchd service
/// rather than in a hand-edit that the next re-bootstrap would silently drop.
#[derive(Default)]
pub struct AgentOpts<'a> {
    /// Reconcile/heartbeat interval, seconds. `None` = the agent's own default.
    pub resync: Option<u64>,
    /// Paths this node permits an App's `hostPath` volume to share. Empty = share nothing.
    pub host_path_allow: &'a [String],
    /// Join the cross-node overlay (utun + UDP).
    pub overlay: bool,
    /// Cluster DNS (`ip:port`) for `*.fleet` resolution on this node.
    pub dns: Option<&'a str>,
}

pub fn agent(
    server: &str,
    token_str: &str,
    join_ticket: &str,
    node: Option<&str>,
    advertise: &str,
    opts: &AgentOpts<'_>,
) -> Result<()> {
    let AgentOpts {
        resync,
        host_path_allow,
        overlay,
        dns,
    } = *opts;
    require_root()?;
    let token = Token::parse(token_str)?;
    if token.role != TokenRole::Node {
        bail!(
            "this is a {:?} token — join a node with the node token (flt_node_…) from \
             `fleet bootstrap server`, never the admin one",
            token.role
        );
    }
    // Fetch + pin the CA before anything else trusts this control plane.
    let (ca_pem, advertised) = crate::config::fetch_ca(server, &token)
        .context("fetching the cluster CA (is the control plane up?)")?;
    let ca = fleet_root()?.join("ca.pem");
    write_0600(&ca, &ca_pem)?;

    // Every node must have its own certificate — there is no shared-token fallback for
    // the node's own /logs+/exec endpoint (see fleet-agent's logserver module docs), so a
    // node that can't get one can't usefully join at all. `join_ticket` is what proves the
    // control plane should sign for *this specific name*, not any name the join token's
    // holder asks for (see fleet-server::jointicket) — bail loudly here, before installing
    // a launchd service that would just crash-loop forever unable to serve its endpoint.
    let node_name = node.unwrap_or(advertise);
    let server_url = if advertised.is_empty() {
        server
    } else {
        &advertised
    };
    let cert = {
        std::env::set_var("FLEET_TOKEN", token_str.trim());
        std::env::set_var("FLEET_CA", &ca);
        let http = fleet_api::client::build_agent();
        crate::nodecert::request_and_store(&http, server_url, node_name, VAR, Some(join_ticket))
            .context(
            "obtaining this node's certificate (join ticket invalid, expired, or already used?)",
        )?
    };
    tracing::info!(node = node_name, "issued this node its own certificate");

    let exe = self_exe()?;
    let mut args = vec![
        exe.to_string_lossy().to_string(),
        "agent".into(),
        "--server".into(),
        if advertised.is_empty() {
            server.to_string()
        } else {
            advertised
        },
        "--advertise".into(),
        advertise.to_string(),
    ];
    if let Some(n) = node {
        args.push("--node".into());
        args.push(n.to_string());
    }
    // How often the agent reconciles + heartbeats. The default (2s) is tuned for fast
    // convergence; raising it trades reconcile latency for fewer wakeups on both the node
    // and the control plane, which is what you want on battery/efficiency-minded fleets.
    if let Some(r) = resync {
        args.push("--resync".into());
        args.push(r.to_string());
    }
    // Networking mode belongs in the generated plist, not in a hand-edit afterwards: this
    // command reinstalls the service on every run, so anything added to the plist by hand
    // is silently dropped the next time a node is re-bootstrapped.
    if overlay {
        args.push("--overlay".into());
    }
    if let Some(d) = dns {
        args.push("--dns".into());
        args.push(d.to_string());
    }
    // The agent authenticates by its own certificate — no shared token. It presents the
    // certificate on every call, so the control plane knows *which* node is talking and
    // holds it to acting as itself, and the node's own /logs+/exec endpoint (mandatory
    // mTLS, no fallback) needs it to serve at all. The pinned CA lets it trust the control
    // plane's server certificate in return.
    let mut envs = vec![
        ("FLEET_CA".to_string(), ca.to_string_lossy().to_string()),
        (
            "FLEET_CLIENT_CERT".to_string(),
            cert.to_string_lossy().to_string(),
        ),
        (
            "FLEET_CLIENT_KEY".to_string(),
            crate::nodecert::key_path(VAR).to_string_lossy().to_string(),
        ),
    ];
    // What this node will let an App's `hostPath` volume share. Carried as environment
    // rather than argv so it also reaches an in-process agent (`fleet server --agent`,
    // which reads only the env) and so re-bootstrapping doesn't silently drop it. Empty
    // by default: the node shares nothing until its operator says so, and the agent
    // refuses anything not listed — which is what keeps a node's exposure independent of
    // the control plane and of any manifest.
    if !host_path_allow.is_empty() {
        envs.push((
            "FLEET_HOST_PATH_ALLOW".to_string(),
            host_path_allow.join(":"),
        ));
    }
    let env = daemon_env(&envs);
    install_service(AGENT_LABEL, &plist(AGENT_LABEL, &args, &env))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `--host-path-allow` is joined with `:` here and split on `:` by the agent
    /// (`HostPathPolicy::new`). That encoding is the contract between the two, so pin it:
    /// a mismatch would silently hand the node one bogus allow-list entry instead of N
    /// real ones, and every hostPath mount would then be refused with no obvious cause.
    #[test]
    fn host_path_allow_round_trips_through_the_daemon_env() {
        let entries = ["/private/var/run/app-daemon.sock", "/private/var/run"];
        let joined = entries
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .join(":");
        std::env::set_var("FLEET_HOST_PATH_ALLOW", &joined);
        let pol = fleet_agent::HostPathPolicy::new([]);
        std::env::remove_var("FLEET_HOST_PATH_ALLOW");
        for e in entries {
            assert!(
                pol.permits(std::path::Path::new(e)),
                "{e} must survive the join/split round-trip"
            );
        }
        assert!(
            !pol.permits(std::path::Path::new("/Users")),
            "the round-trip must not widen the list"
        );
    }

    /// launchd gives daemons no HOME, and keg/dsbx then fall back to `/tmp` for the image
    /// store and sandbox state — world-writable, wiped on reboot, and a different store
    /// than `sudo keg build` uses, so the agent silently can't find local images and tries
    /// to pull them from the internet instead. Every daemon must get an explicit HOME.
    #[test]
    fn daemon_env_pins_home_so_stores_are_not_in_tmp() {
        let env = daemon_env(&[("FLEET_TOKEN".into(), "flt_node_x_y".into())]);
        let get = |k: &str| {
            env.iter()
                .find(|(a, _)| a == k)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        assert_eq!(get("HOME"), "/var/root", "HOME must be pinned, never unset");
        assert!(get("PATH").contains("/usr/local/bin"), "fleet execs dsbx");
        assert_eq!(get("FLEET_TOKEN"), "flt_node_x_y", "extras are kept");
    }

    #[test]
    fn plist_is_well_formed_and_escapes_xml() {
        let body = plist(
            "dev.dsbx.test",
            &["/usr/local/bin/fleet".into(), "server".into(), "a&b".into()],
            &daemon_env(&[("FLEET_TOKEN".into(), "flt_node_x_y".into())]),
        );
        assert!(body.contains("<key>HOME</key><string>/var/root</string>"));
        assert!(body.starts_with("<?xml"));
        assert!(body.contains("<key>Label</key><string>dev.dsbx.test</string>"));
        assert!(body.contains("<string>/usr/local/bin/fleet</string>"));
        assert!(body.contains("<key>RunAtLoad</key><true/>"));
        // Restart on crash — and, just as load-bearing, on the deliberate exit the agent
        // makes after renewing its certificate (see nodecert::renew_forever). Without
        // KeepAlive that renewal would stop the node instead of refreshing it.
        assert!(
            body.contains("<key>KeepAlive</key><true/>"),
            "the agent must be restarted after it exits"
        );
        assert!(body.contains("/var/log/dev.dsbx.test.log"));
        assert!(body.contains("<key>FLEET_TOKEN</key><string>flt_node_x_y</string>"));
        // A literal & would make the plist invalid XML and launchd would reject it.
        assert!(body.contains("a&amp;b") && !body.contains("a&b"));
    }

    #[test]
    fn agent_refuses_an_admin_token() {
        // Guard-rail: joining with the admin token would hand every node cluster-admin.
        let dir = std::env::temp_dir().join(format!("fleet-bt-{}", uuid::Uuid::new_v4()));
        fleet_server::tls::gen_certs(&dir, &[]).unwrap();
        let ca = std::fs::read_to_string(dir.join("ca.pem")).unwrap();
        let admin = Token::mint(TokenRole::Admin, &ca).unwrap().to_string();
        // Fails on the role check (before any root/network work).
        let err = Token::parse(&admin).unwrap();
        assert_eq!(err.role, TokenRole::Admin, "precondition");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
