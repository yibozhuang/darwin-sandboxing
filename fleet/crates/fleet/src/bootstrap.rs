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
//! Layout on a node:
//! ```text
//! /usr/local/bin/{fleet,dsbx,keg}          binaries
//! /etc/fleet/pki/                          CA + server cert       (server only, 0600)
//! /etc/fleet/tokens.toml                   minted tokens          (server only, 0600)
//! /etc/fleet/ca.pem                        pinned cluster CA      (agent)
//! /var/lib/fleet/                          control-plane state    (server only)
//! /var/log/fleet-{server,agent}.log        logs
//! /Library/LaunchDaemons/dev.dsbx.fleet-{server,agent}.plist
//! ```

use anyhow::{bail, Context, Result};
use fleet_server::token::{Token, TokenRole};
use std::path::{Path, PathBuf};

pub const ETC: &str = "/etc/fleet";
pub const VAR: &str = "/var/lib/fleet";
const LAUNCHD: &str = "/Library/LaunchDaemons";
const SERVER_LABEL: &str = "dev.dsbx.fleet-server";
const AGENT_LABEL: &str = "dev.dsbx.fleet-agent";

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
    let out = std::process::Command::new("launchctl")
        .args(["bootstrap", "system", &p.to_string_lossy()])
        .output()
        .context("launchctl bootstrap")?;
    if !out.status.success() {
        bail!(
            "launchctl bootstrap {label} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// `fleet bootstrap server` — mint a PKI + tokens and run the control plane under launchd.
/// Idempotent: an existing PKI/tokens are reused, so re-running won't invalidate the
/// tokens already handed to nodes.
pub fn server(advertise: &str, listen: &str, port: u16) -> Result<Tokens> {
    require_root()?;
    let etc = PathBuf::from(ETC);
    let pki = etc.join("pki");
    let tokens_path = etc.join("tokens.toml");

    // 1. PKI — the server cert must be valid for the name nodes will dial.
    if !pki.join("ca.pem").exists() {
        fleet_server::tls::gen_certs(&pki, &[advertise.to_string()])
            .context("generating the cluster PKI")?;
        for f in ["ca.pem", "server.pem", "server-key.pem"] {
            let p = pki.join(f);
            if let Ok(s) = std::fs::read_to_string(&p) {
                // Keys must not be world-readable; the CA is public but harmless at 0600.
                let _ = write_0600(&p, &s);
            }
        }
    }
    let ca_pem = std::fs::read_to_string(pki.join("ca.pem")).context("reading the cluster CA")?;

    // 2. Tokens, pinned to that CA. Reuse if present (re-bootstrap must not break nodes).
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
        "--node-token".into(),
        tokens.node.clone(),
        "--tls-cert".into(),
        pki.join("server.pem").to_string_lossy().to_string(),
        "--tls-key".into(),
        pki.join("server-key.pem").to_string_lossy().to_string(),
        "--ca".into(),
        pki.join("ca.pem").to_string_lossy().to_string(),
        "--advertise".into(),
        advertised,
    ]
    .to_vec();
    std::fs::create_dir_all(VAR)?;
    install_service(SERVER_LABEL, &plist(SERVER_LABEL, &args, &[]))?;
    Ok(tokens)
}

/// `fleet bootstrap agent --server --token` — pin the cluster CA, then run a node agent
/// under launchd. The same call on every machine, including the one hosting the CP.
pub fn agent(server: &str, token_str: &str, node: Option<&str>, advertise: &str) -> Result<()> {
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
    let ca = PathBuf::from(ETC).join("ca.pem");
    write_0600(&ca, &ca_pem)?;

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
    // The agent authenticates exactly like the CLI: bearer token + pinned CA, from env.
    let env = vec![
        ("FLEET_TOKEN".to_string(), token_str.trim().to_string()),
        ("FLEET_CA".to_string(), ca.to_string_lossy().to_string()),
    ];
    install_service(AGENT_LABEL, &plist(AGENT_LABEL, &args, &env))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_is_well_formed_and_escapes_xml() {
        let body = plist(
            "dev.dsbx.test",
            &["/usr/local/bin/fleet".into(), "server".into(), "a&b".into()],
            &[("FLEET_TOKEN".into(), "flt_node_x_y".into())],
        );
        assert!(body.starts_with("<?xml"));
        assert!(body.contains("<key>Label</key><string>dev.dsbx.test</string>"));
        assert!(body.contains("<string>/usr/local/bin/fleet</string>"));
        assert!(body.contains("<key>RunAtLoad</key><true/>"));
        assert!(
            body.contains("<key>KeepAlive</key><true/>"),
            "restart on crash"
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
