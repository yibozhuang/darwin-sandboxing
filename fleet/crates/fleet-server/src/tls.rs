// SPDX-License-Identifier: MIT

//! TLS for the control plane. `gen_certs` mints a small PKI (a CA + a server cert +
//! a client cert) so a cluster can run encrypted with mutual authentication;
//! `serve_tls` runs the apiserver over HTTPS, optionally requiring a client cert
//! signed by the CA (mTLS). All pure Rust (rcgen + rustls), no openssl shell-out.

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose, SanType};
use std::net::IpAddr;
use std::path::Path;

/// The identity on `client.pem` — also what the control plane presents when it dials
/// *into* a node's own `/logs`+`/exec` endpoint to proxy a `fleet logs`/`fleet exec` (see
/// `proxy.rs`). A node verifying that channel checks the caller's Common Name is exactly
/// this, not merely "signed by our CA": every node certificate is also CA-signed, so
/// accepting any CA-signed cert there would let one node reach another's `/exec`. A named
/// constant so the two ends (minting here, verifying on the node) can't drift apart.
pub const CP_CLIENT_CN: &str = "fleet-client";

/// Mint `ca.pem`, `server.pem`/`server-key.pem`, `client.pem`/`client-key.pem` into
/// `dir`. `sans` are extra DNS names / IPs the server cert is valid for (localhost +
/// 127.0.0.1 are always included) — pass your nodes' hostnames/IPs for a real cluster.
pub fn gen_certs(dir: &Path, sans: &[String]) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)?;

    // Certificate authority.
    let ca_key = KeyPair::generate()?;
    let mut ca = CertificateParams::new(vec![])?;
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name.push(DnType::CommonName, "fleet-ca");
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca.self_signed(&ca_key)?;

    // Server certificate (with SANs), signed by the CA.
    let mut san_types = vec![
        SanType::DnsName("localhost".try_into()?),
        SanType::IpAddress("127.0.0.1".parse::<IpAddr>()?),
    ];
    for s in sans {
        san_types.push(match s.parse::<IpAddr>() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) => SanType::DnsName(s.as_str().try_into()?),
        });
    }
    let srv_key = KeyPair::generate()?;
    let mut srv = CertificateParams::new(vec![])?;
    srv.subject_alt_names = san_types;
    srv.distinguished_name
        .push(DnType::CommonName, "fleet-server");
    let srv_cert = srv.signed_by(&srv_key, &ca_cert, &ca_key)?;

    // Client certificate (for mTLS), signed by the CA.
    let cli_key = KeyPair::generate()?;
    let mut cli = CertificateParams::new(vec![])?;
    cli.distinguished_name
        .push(DnType::CommonName, CP_CLIENT_CN);
    let cli_cert = cli.signed_by(&cli_key, &ca_cert, &ca_key)?;

    std::fs::write(dir.join("ca.pem"), ca_cert.pem())?;
    // The CA's private key. Without it the PKI is one-shot: the control plane could never
    // issue another certificate, so per-node identities (and their renewal) are impossible.
    // It is the most sensitive file in the cluster — anyone holding it can mint any
    // identity — so it is written 0600 and never leaves the control plane.
    write_secret(&dir.join("ca-key.pem"), &ca_key.serialize_pem())?;
    std::fs::write(dir.join("server.pem"), srv_cert.pem())?;
    write_secret(&dir.join("server-key.pem"), &srv_key.serialize_pem())?;
    std::fs::write(dir.join("client.pem"), cli_cert.pem())?;
    write_secret(&dir.join("client-key.pem"), &cli_key.serialize_pem())?;
    Ok(())
}

/// Write a private key 0600. A key readable by any local user is not a key.
fn write_secret(p: &Path, pem: &str) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(p, pem)?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// How long an issued node certificate is valid.
///
/// Deliberately short-lived: the whole point of per-node certificates over a shared bearer
/// token is that a stolen credential **expires**. A 10-year cert is a bearer token with
/// extra steps. Agents renew at [`RENEW_AFTER`], which leaves ~45 days of slack for a
/// control plane that's down, partitioned, or waiting on an operator — renewal failure,
/// not expiry, is the realistic hazard, so the window is generous.
pub const NODE_CERT_DAYS: i64 = 90;
/// Renew once the certificate is this old (half its life).
pub const RENEW_AFTER_DAYS: i64 = 45;

/// Sign a node's certificate signing request, as the cluster CA.
///
/// `node` is the identity the caller **proved** — never what the CSR asked for. A CSR is
/// attacker-controlled input: if we honoured its Common Name, any node holding the join
/// token could request `CN=some-other-node` and impersonate it, which is exactly the
/// property per-node identity exists to prevent. So the CN is overwritten here, and the
/// CSR contributes only its public key.
///
/// The certificate is dual-purpose: `ClientAuth` (present it to the control plane, as
/// today) *and* `ServerAuth` with `node` as its SAN — the same certificate also serves the
/// node's own `/logs`+`/exec` endpoint over TLS, so the control plane can verify *that*
/// it's really talking to this node when it proxies a client's `fleet logs`/`fleet exec`.
/// One identity, both directions — a separate server certificate would just be the same
/// key material issued twice.
pub fn sign_node_csr(
    ca_pem: &str,
    ca_key_pem: &str,
    csr_pem: &str,
    node: &str,
) -> anyhow::Result<String> {
    use rcgen::{CertificateSigningRequestParams, ExtendedKeyUsagePurpose};

    let ca_key = KeyPair::from_pem(ca_key_pem)?;
    let ca_params = CertificateParams::from_ca_cert_pem(ca_pem)?;
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let mut csr = CertificateSigningRequestParams::from_pem(csr_pem)?;
    // Identity is ours to assign, not the requester's to claim.
    csr.params.distinguished_name = rcgen::DistinguishedName::new();
    csr.params
        .distinguished_name
        .push(DnType::CommonName, node.to_string());
    // A node cert authenticates a client (to the CP) and, dually, this node's own
    // TLS-served endpoint (to the CP, when it proxies logs/exec) — but it must never be
    // usable as a CA, or a node could mint identities of its own.
    csr.params.is_ca = IsCa::NoCa;
    csr.params.use_authority_key_identifier_extension = true;
    csr.params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::ServerAuth,
    ];
    // The ServerAuth half needs a SAN naming this node, or a client dialing it by that
    // name can never verify the handshake — mirrors gen_certs' own IP-vs-DNS handling.
    csr.params.subject_alt_names = vec![match node.parse::<IpAddr>() {
        Ok(ip) => SanType::IpAddress(ip),
        Err(_) => SanType::DnsName(node.to_string().try_into()?),
    }];
    let now = time::OffsetDateTime::now_utc();
    // A minute of backdating absorbs clock skew between the CP and a joining node.
    csr.params.not_before = now - time::Duration::minutes(1);
    csr.params.not_after = now + time::Duration::days(NODE_CERT_DAYS);

    Ok(csr.signed_by(&ca_cert, &ca_key)?.pem())
}

pub(crate) fn load_certs(
    path: &Path,
) -> anyhow::Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let data = std::fs::read(path)?;
    let mut r = std::io::BufReader::new(&data[..]);
    Ok(rustls_pemfile::certs(&mut r).collect::<Result<Vec<_>, _>>()?)
}

pub(crate) fn load_key(path: &Path) -> anyhow::Result<rustls::pki_types::PrivateKeyDer<'static>> {
    let data = std::fs::read(path)?;
    let mut r = std::io::BufReader::new(&data[..]);
    rustls_pemfile::private_key(&mut r)?
        .ok_or_else(|| anyhow::anyhow!("no private key in {}", path.display()))
}

/// Build a server TLS config. `require_client_cert` distinguishes the apiserver's
/// **optional but verified** mTLS (a connection may present a cert or not; presenting one
/// that doesn't chain to the CA is rejected either way) from a **mandatory** mTLS listener
/// like a node's own `/logs`+`/exec` endpoint, which only the control plane may ever reach.
fn build_tls_config(
    cert: &Path,
    key: &Path,
    client_ca: Option<&Path>,
    require_client_cert: bool,
) -> anyhow::Result<rustls::ServerConfig> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let certs = load_certs(cert)?;
    let key = load_key(key)?;

    let builder = rustls::ServerConfig::builder();
    match client_ca {
        Some(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            for c in load_certs(ca)? {
                roots.add(c)?;
            }
            Ok(builder
                .with_client_cert_verifier(crate::peercert::client_auth(
                    roots,
                    require_client_cert,
                )?)
                .with_single_cert(certs, key)?)
        }
        None => Ok(builder.with_no_client_auth().with_single_cert(certs, key)?),
    }
}

/// Serve `app` over HTTPS.
///
/// With `client_ca`, client certificates are **optional but verified**: a connection may
/// present one or not, and one that does must chain to the cluster CA (rustls rejects it
/// during the handshake otherwise). Optional rather than mandatory because requiring certs
/// would lock out every token-only client — your CLI holds a token, not a certificate.
/// When a client does present one, its verified Common Name rides along as a
/// [`crate::peercert::PeerIdentity`] so handlers can authorize *which* node is calling.
pub async fn serve_tls(
    addr: &str,
    app: axum::Router,
    cert: &Path,
    key: &Path,
    client_ca: Option<&Path>,
) -> anyhow::Result<()> {
    let config = build_tls_config(cert, key, client_ca, false)?;
    let addr: std::net::SocketAddr = addr.parse()?;
    tracing::info!(%addr, mtls = client_ca.is_some(), "fleet apiserver listening (TLS)");
    // Graceful shutdown: on SIGTERM/SIGINT stop accepting + drain in-flight, then return.
    let handle = axum_server::Handle::new();
    {
        let handle = handle.clone();
        tokio::spawn(async move {
            crate::shutdown_signal().await;
            handle.graceful_shutdown(Some(std::time::Duration::from_secs(10)));
        });
    }
    let tls = axum_server::tls_rustls::RustlsConfig::from_config(std::sync::Arc::new(config));
    // Wrap the TLS acceptor so each request carries the peer's verified identity.
    let acceptor =
        crate::peercert::IdentityAcceptor::new(axum_server::tls_rustls::RustlsAcceptor::new(tls));
    axum_server::bind(addr)
        .handle(handle)
        .acceptor(acceptor)
        .serve(app.into_make_service())
        .await?;
    tracing::info!("apiserver stopped (TLS)");
    Ok(())
}

/// As [`serve_tls`], but on a listener the caller already bound (so it can learn an
/// ephemeral port before serving) — for a node's own `/logs`+`/exec` endpoint.
///
/// Client-cert verification is **optional at the TLS layer**, deliberately: a *mandatory*
/// handshake would refuse an uncertified connection before it ever reaches the app, which
/// would also swallow `/healthz`+`/metrics` — those need to stay reachable by a plain
/// scraper with no cluster certificate at all. The real gate is at the application layer
/// (the caller's `require_cp_identity`-style middleware, checking `PeerIdentity` against
/// [`CP_CLIENT_CN`]), which sees every connection's identity (or lack of one) and can make
/// the right call per-route. `client_ca` is required (not optional) all the same: without
/// it there'd be nothing to validate a *presented* certificate against.
pub async fn serve_tls_on(
    listener: std::net::TcpListener,
    app: axum::Router,
    cert: &Path,
    key: &Path,
    client_ca: &Path,
) -> anyhow::Result<()> {
    let config = build_tls_config(cert, key, Some(client_ca), false)?;
    listener.set_nonblocking(true)?;
    let tls = axum_server::tls_rustls::RustlsConfig::from_config(std::sync::Arc::new(config));
    let acceptor =
        crate::peercert::IdentityAcceptor::new(axum_server::tls_rustls::RustlsAcceptor::new(tls));
    axum_server::from_tcp(listener)
        .acceptor(acceptor)
        .serve(app.into_make_service())
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mints_a_usable_pki() {
        let dir = std::env::temp_dir().join(format!("fleet-tls-{}", std::process::id()));
        gen_certs(&dir, &["node-a.local".into(), "10.0.0.5".into()]).unwrap();
        for f in [
            "ca.pem",
            "server.pem",
            "server-key.pem",
            "client.pem",
            "client-key.pem",
        ] {
            let p = dir.join(f);
            assert!(p.exists(), "{f} missing");
            assert!(
                std::fs::read_to_string(&p).unwrap().contains("BEGIN"),
                "{f} not PEM"
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod signing_tests {
    use super::*;

    fn pki() -> (std::path::PathBuf, String, String) {
        let dir = std::env::temp_dir().join(format!("fleet-sign-{}", uuid::Uuid::new_v4()));
        gen_certs(&dir, &["cp.local".into()]).unwrap();
        let ca = std::fs::read_to_string(dir.join("ca.pem")).unwrap();
        let key = std::fs::read_to_string(dir.join("ca-key.pem")).unwrap();
        (dir, ca, key)
    }

    /// A node generates its own keypair and sends only a CSR — the private key must never
    /// leave the node, or "identity" means nothing.
    fn csr_for(claimed_cn: &str) -> String {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(vec![]).unwrap();
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, claimed_cn);
        p.serialize_request(&key).unwrap().pem().unwrap()
    }

    fn cn_of(cert_pem: &str) -> String {
        let p = CertificateParams::from_ca_cert_pem(cert_pem).unwrap();
        p.distinguished_name
            .get(&DnType::CommonName)
            .and_then(|v| match v {
                rcgen::DnValue::Utf8String(s) => Some(s.clone()),
                rcgen::DnValue::PrintableString(s) => Some(format!("{s:?}")),
                _ => None,
            })
            .unwrap_or_default()
    }

    /// The CA private key must be persisted, or the control plane can never issue another
    /// certificate — no per-node identity, and no renewal. It was previously generated in
    /// memory and dropped, leaving a one-shot PKI.
    #[test]
    fn ca_key_is_persisted_and_can_sign() {
        let (dir, ca, ca_key) = pki();
        assert!(dir.join("ca-key.pem").exists(), "the CA key must be kept");
        let cert = sign_node_csr(&ca, &ca_key, &csr_for("bravo"), "bravo").unwrap();
        assert!(cert.contains("BEGIN CERTIFICATE"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **The** security property: a CSR is attacker-controlled. A node that asks for
    /// someone else's Common Name must get its *own* identity back, not the one it claimed
    /// — otherwise any node holding the join token could impersonate any other node, which
    /// is precisely what per-node identity exists to stop.
    #[test]
    fn a_csr_cannot_claim_another_nodes_identity() {
        let (dir, ca, ca_key) = pki();
        // bravo authenticates as itself but asks to be "charlie" (or the CP, or a wildcard).
        for claim in ["charlie.local", "control-plane", "*", "bravo.local"] {
            let cert = sign_node_csr(&ca, &ca_key, &csr_for(claim), "bravo.local").unwrap();
            assert_eq!(
                cn_of(&cert),
                "bravo.local",
                "CSR claimed {claim:?}; the signed identity must be who we authenticated"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Node certs must expire — a credential that never expires is a bearer token with
    /// extra steps, and rcgen's default validity runs to the year 4096.
    #[test]
    fn node_certs_are_short_lived_and_never_a_ca() {
        let (dir, ca, ca_key) = pki();
        let cert = sign_node_csr(&ca, &ca_key, &csr_for("bravo"), "bravo").unwrap();
        let p = CertificateParams::from_ca_cert_pem(&cert).unwrap();
        let life = p.not_after - p.not_before;
        assert!(
            life <= time::Duration::days(NODE_CERT_DAYS + 1)
                && life >= time::Duration::days(NODE_CERT_DAYS - 1),
            "expected ~{NODE_CERT_DAYS}d validity, got {life}"
        );
        // Renewal must happen with real slack before expiry. These are consts, so assert
        // it at compile time — a bad pairing should never build, let alone ship.
        const _: () = assert!(
            RENEW_AFTER_DAYS > 0 && RENEW_AFTER_DAYS <= NODE_CERT_DAYS / 2,
            "renew-after must leave a wide grace window before expiry"
        );
        // A node cert must not be usable as a CA — a node could otherwise mint identities.
        assert!(
            matches!(p.is_ca, IsCa::NoCa),
            "node certs must never be CAs"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A node cert is dual-purpose: `ClientAuth` (present it to the CP, as always) *and*
    /// `ServerAuth` with the node's own name as SAN — the same certificate also serves the
    /// node's `/logs`+`/exec` endpoint over TLS, so the CP can verify it's really talking
    /// to that node when it proxies a client's request. No SAN means no TLS client can ever
    /// verify a handshake against this cert as a server identity.
    #[test]
    fn node_certs_carry_both_ekus_and_a_matching_san() {
        let (dir, ca, ca_key) = pki();
        let cert = sign_node_csr(&ca, &ca_key, &csr_for("bravo"), "bravo.local").unwrap();
        let p = CertificateParams::from_ca_cert_pem(&cert).unwrap();
        assert!(
            p.extended_key_usages
                .contains(&rcgen::ExtendedKeyUsagePurpose::ClientAuth),
            "must still authenticate to the CP"
        );
        assert!(
            p.extended_key_usages
                .contains(&rcgen::ExtendedKeyUsagePurpose::ServerAuth),
            "must be usable as this node's own TLS server identity"
        );
        assert!(
            matches!(
                p.subject_alt_names.as_slice(),
                [SanType::DnsName(n)] if n.as_str() == "bravo.local"
            ),
            "SAN must name this node, got {:?}",
            p.subject_alt_names
        );

        // An IP-named node gets an IP SAN, not a (invalid) DNS one — mirrors gen_certs.
        let ip_cert = sign_node_csr(&ca, &ca_key, &csr_for("x"), "10.0.0.5").unwrap();
        let ip_p = CertificateParams::from_ca_cert_pem(&ip_cert).unwrap();
        assert!(
            matches!(
                ip_p.subject_alt_names.as_slice(),
                [SanType::IpAddress(ip)] if ip.to_string() == "10.0.0.5"
            ),
            "SAN must be an IP for an IP-named node, got {:?}",
            ip_p.subject_alt_names
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Private keys must not be world-readable. `client-key.pem` was shipping 0644.
    #[test]
    fn every_private_key_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, _, _) = pki();
        for f in ["ca-key.pem", "server-key.pem", "client-key.pem"] {
            let mode = std::fs::metadata(dir.join(f)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{f} must be 0600, got {mode:o}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
