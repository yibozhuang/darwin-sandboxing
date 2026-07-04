//! TLS for the control plane. `gen_certs` mints a small PKI (a CA + a server cert +
//! a client cert) so a cluster can run encrypted with mutual authentication;
//! `serve_tls` runs the apiserver over HTTPS, optionally requiring a client cert
//! signed by the CA (mTLS). All pure Rust (rcgen + rustls), no openssl shell-out.

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose, SanType};
use std::net::IpAddr;
use std::path::Path;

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
        .push(DnType::CommonName, "fleet-client");
    let cli_cert = cli.signed_by(&cli_key, &ca_cert, &ca_key)?;

    std::fs::write(dir.join("ca.pem"), ca_cert.pem())?;
    std::fs::write(dir.join("server.pem"), srv_cert.pem())?;
    std::fs::write(dir.join("server-key.pem"), srv_key.serialize_pem())?;
    std::fs::write(dir.join("client.pem"), cli_cert.pem())?;
    std::fs::write(dir.join("client-key.pem"), cli_key.serialize_pem())?;
    Ok(())
}

fn load_certs(path: &Path) -> anyhow::Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let data = std::fs::read(path)?;
    let mut r = std::io::BufReader::new(&data[..]);
    Ok(rustls_pemfile::certs(&mut r).collect::<Result<Vec<_>, _>>()?)
}

fn load_key(path: &Path) -> anyhow::Result<rustls::pki_types::PrivateKeyDer<'static>> {
    let data = std::fs::read(path)?;
    let mut r = std::io::BufReader::new(&data[..]);
    rustls_pemfile::private_key(&mut r)?
        .ok_or_else(|| anyhow::anyhow!("no private key in {}", path.display()))
}

/// Serve `app` over HTTPS. With `client_ca`, requires a client cert signed by it
/// (mutual TLS) — so only nodes holding a fleet-issued client cert can connect.
pub async fn serve_tls(
    addr: &str,
    app: axum::Router,
    cert: &Path,
    key: &Path,
    client_ca: Option<&Path>,
) -> anyhow::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let certs = load_certs(cert)?;
    let key = load_key(key)?;

    let builder = rustls::ServerConfig::builder();
    let config = match client_ca {
        Some(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            for c in load_certs(ca)? {
                roots.add(c)?;
            }
            let verifier =
                rustls::server::WebPkiClientVerifier::builder(std::sync::Arc::new(roots))
                    .build()?;
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)?
        }
        None => builder.with_no_client_auth().with_single_cert(certs, key)?,
    };

    let addr: std::net::SocketAddr = addr.parse()?;
    let tls = axum_server::tls_rustls::RustlsConfig::from_config(std::sync::Arc::new(config));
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
    axum_server::bind_rustls(addr, tls)
        .handle(handle)
        .serve(app.into_make_service())
        .await?;
    tracing::info!("apiserver stopped (TLS)");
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
