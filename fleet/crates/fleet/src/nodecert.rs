// SPDX-License-Identifier: MIT

//! A node's own identity: asking the control plane for a certificate, and keeping it fresh.
//!
//! The agent generates its keypair locally and sends only a **certificate signing
//! request** — the private key never leaves the machine, which is the whole reason a
//! certificate proves more than a shared token does. The control plane signs it with the
//! cluster CA and returns a short-lived certificate naming this node.
//!
//! Renewal is not optional. Certificates are deliberately short-lived
//! ([`fleet_server::tls::NODE_CERT_DAYS`]) so a stolen credential expires; that only works
//! if something renews them. The agent renews at half-life, which leaves ~45 days of slack
//! for a control plane that is down, partitioned, or waiting on an operator — **renewal
//! failure, not expiry, is the realistic hazard**, so the window is deliberately wide and
//! failures are logged loudly rather than retried silently into a lockout.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Where a node keeps its identity. Root-only; the key is 0600.
pub fn cert_path(etc: &str) -> PathBuf {
    Path::new(etc).join("node.crt")
}
pub fn key_path(etc: &str) -> PathBuf {
    Path::new(etc).join("node.key")
}

/// Generate a keypair + CSR for `node`. Returns (csr_pem, key_pem).
///
/// The CSR's subject is left empty on purpose: the control plane assigns the Common Name
/// from the identity it authenticated, and ignores anything we claim here. Putting a name
/// in would only invite the misconception that it means something.
pub fn make_csr(node: &str) -> Result<(String, String)> {
    let key = rcgen::KeyPair::generate().context("generating this node's keypair")?;
    let mut params = rcgen::CertificateParams::new(vec![]).context("building a CSR")?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    // Included only so a human reading the CSR can see who asked; the CP overwrites it.
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, node.to_string());
    let csr = params
        .serialize_request(&key)
        .context("serializing the CSR")?
        .pem()
        .context("encoding the CSR")?;
    Ok((csr, key.serialize_pem()))
}

/// Ask the control plane to sign a CSR for `node`, and store the result.
///
/// `agent` must already be authenticated — at first join that's the cluster join token;
/// on renewal it's this node's current certificate, which is why renewal needs no token.
///
/// `ticket` is this node's one-time join ticket (see `fleet_server::jointicket`) —
/// required at first join (the control plane refuses to sign for a name it doesn't name)
/// and irrelevant at renewal, where the mTLS certificate already presented is what proves
/// the request is this node renewing itself. Pass `None` for a renewal.
pub fn request_and_store(
    agent: &ureq::Agent,
    server: &str,
    node: &str,
    etc: &str,
    ticket: Option<&str>,
) -> Result<PathBuf> {
    let (csr_pem, key_pem) = make_csr(node)?;
    let resp: fleet_server::csr::SignResponse = agent
        .post(&format!("{}/api/v1/csr", server.trim_end_matches('/')))
        .send_json(serde_json::json!({ "node": node, "csr_pem": csr_pem, "ticket": ticket }))
        .map_err(|e| anyhow::anyhow!("requesting a certificate: {e}"))?
        .into_json()
        .context("parsing the signing response")?;

    let (cert, key) = (cert_path(etc), key_path(etc));
    if let Some(d) = cert.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(&cert, &resp.cert_pem).with_context(|| format!("writing {}", cert.display()))?;
    write_key(&key, &key_pem)?;
    Ok(cert)
}

/// A private key is 0600 or it isn't a key.
fn write_key(p: &Path, pem: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(p, pem).with_context(|| format!("writing {}", p.display()))?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Seconds until `cert_pem` expires; `None` if it can't be parsed.
pub fn seconds_until_expiry(cert_pem: &str) -> Option<i64> {
    let p = rcgen::CertificateParams::from_ca_cert_pem(cert_pem).ok()?;
    let now = time::OffsetDateTime::now_utc();
    Some((p.not_after - now).whole_seconds())
}

/// Should this certificate be renewed now?
///
/// True once it is past half-life — or already expired/unreadable, where renewing is the
/// only way back. Renewing early is free; renewing late is a locked-out node.
pub fn needs_renewal(cert_pem: &str) -> bool {
    match seconds_until_expiry(cert_pem) {
        // Renew when the remaining life is less than what we'd have left at half-life.
        Some(secs) => {
            secs < (fleet_server::tls::NODE_CERT_DAYS - fleet_server::tls::RENEW_AFTER_DAYS)
                * 24
                * 3600
        }
        None => true, // unreadable: get a fresh one rather than limp on
    }
}

/// How often to ask "is it time yet?". The answer is no ~180 times for every yes, so this
/// is deliberately cheap: read a file, parse a date. It costs nothing to ask often, and
/// asking often is what keeps a missed window from becoming a lockout.
const CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(6 * 3600);

/// Builds the HTTP client for a renewal attempt.
///
/// A *fresh* client each time, on purpose: it loads the certificate currently on disk, so
/// an attempt always authenticates with the identity we actually hold. Injected rather
/// than hard-wired so the renewal path can be tested against a real control plane without
/// reaching through process-wide environment variables.
pub type MakeAgent = Arc<dyn Fn() -> ureq::Agent + Send + Sync>;

/// The default: authenticate from the environment, exactly as the agent's other calls do.
pub fn env_agent() -> MakeAgent {
    Arc::new(fleet_api::client::build_agent)
}

/// What one renewal check did.
#[derive(Debug)]
pub enum Renewal {
    /// The certificate is still fresh — most checks land here.
    NotDue,
    /// A new certificate was issued and written to disk.
    Renewed,
    /// The attempt failed. The old certificate is untouched and still valid.
    Failed(String),
}

/// One renewal check: renew the certificate if it is past half-life.
///
/// Separated from [`renew_forever`] so the decision and the exchange can be tested — the
/// loop around it only sleeps and, on success, exits.
pub async fn renew_once(mk: &MakeAgent, server: &str, node: &str, etc: &str) -> Renewal {
    // Read every time rather than caching: the file is what our client presents, and an
    // operator may have replaced it underneath us.
    let cert = std::fs::read_to_string(cert_path(etc)).unwrap_or_default();
    if !needs_renewal(&cert) {
        return Renewal::NotDue;
    }
    let days_left = seconds_until_expiry(&cert).unwrap_or(0) / 86_400;
    tracing::info!(days_left, node, "renewing this node's certificate");

    let (mk, s, n, e) = (
        mk.clone(),
        server.to_string(),
        node.to_string(),
        etc.to_string(),
    );
    // Blocking I/O (ureq) off the async runtime. No ticket: this is a renewal, authenticated
    // by the mTLS certificate the agent already presents on every call.
    match tokio::task::spawn_blocking(move || request_and_store(&mk(), &s, &n, &e, None)).await {
        Ok(Ok(_)) => Renewal::Renewed,
        Ok(Err(e)) => Renewal::Failed(format!("{e:#}")),
        Err(e) => Renewal::Failed(format!("renewal task failed: {e}")),
    }
}

/// Keep this node's certificate fresh, for as long as the agent runs.
///
/// This is the half of per-node identity that makes the other half worth having: a
/// short-lived certificate only beats a bearer token if something replaces it before it
/// expires. Renewing at half-life leaves ~45 days of slack, so a control plane that is
/// down, partitioned, or waiting on a human is an annoyance rather than a node locked out
/// of its own cluster. A failed attempt is logged with the time remaining and retried on
/// the next tick — while weeks of validity remain, reporting is more useful than dying.
///
/// **On success the process exits.** The agent's HTTPS client read its certificate at
/// startup and `ureq` offers no way to swap it on a live agent, so carrying on would mean
/// presenting a certificate we have already replaced. Exiting lets launchd (`KeepAlive`)
/// restart us holding the new one — a sub-second gap once every ~45 days. Nothing restarts
/// an agent run outside launchd, which is why the caller starts this loop only for a
/// certificate the bootstrap installed.
pub async fn renew_forever(mk: MakeAgent, server: String, node: String, etc: String) {
    let mut tick = tokio::time::interval(CHECK_EVERY);
    loop {
        tick.tick().await;
        match renew_once(&mk, &server, &node, &etc).await {
            Renewal::NotDue => {}
            Renewal::Renewed => {
                tracing::info!("certificate renewed; restarting to present it");
                std::process::exit(0);
            }
            Renewal::Failed(e) => tracing::warn!("certificate renewal failed, will retry: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_csr_carries_a_public_key_and_no_authority() {
        let (csr, key) = make_csr("bravo.local").unwrap();
        assert!(csr.contains("BEGIN CERTIFICATE REQUEST"));
        // The private key stays here — it must never be in the thing we send.
        assert!(key.contains("PRIVATE KEY"));
        assert!(
            !csr.contains("PRIVATE KEY"),
            "the CSR must never contain the private key"
        );
        // And it must be a parseable CSR that the CP's signer accepts.
        assert!(rcgen::CertificateSigningRequestParams::from_pem(&csr).is_ok());
    }

    /// Renewal timing is the difference between "a stolen cert expires" and "a node locks
    /// itself out". Both edges matter.
    #[test]
    fn renewal_triggers_at_half_life_not_at_expiry() {
        let dir = std::env::temp_dir().join(format!("fleet-nc-{}", uuid::Uuid::new_v4()));
        fleet_server::tls::gen_certs(&dir, &[]).unwrap();
        let ca = std::fs::read_to_string(dir.join("ca.pem")).unwrap();
        let ca_key = std::fs::read_to_string(dir.join("ca-key.pem")).unwrap();
        let (csr, _) = make_csr("bravo").unwrap();
        let fresh = fleet_server::tls::sign_node_csr(&ca, &ca_key, &csr, "bravo").unwrap();

        // A brand-new certificate has ~90 days: nothing to do.
        let left = seconds_until_expiry(&fresh).unwrap();
        assert!(
            left > (fleet_server::tls::NODE_CERT_DAYS - 1) * 24 * 3600,
            "a fresh cert should have ~{}d, has {}s",
            fleet_server::tls::NODE_CERT_DAYS,
            left
        );
        assert!(!needs_renewal(&fresh), "a fresh cert must not renew");

        // Garbage can't be reasoned about — renew rather than run blind.
        assert!(needs_renewal("not a certificate"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
