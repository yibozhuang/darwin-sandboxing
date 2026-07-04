//! Shared HTTP client construction for the CLI and the agent, so both authenticate
//! identically from the environment:
//!   - `FLEET_TOKEN`        — bearer token on every request
//!   - `FLEET_CA`           — trust this CA (talk HTTPS to a `--tls-cert` server)
//!   - `FLEET_CLIENT_CERT` + `FLEET_CLIENT_KEY` — present a client cert (mutual TLS)

use std::path::Path;
use std::sync::Arc;

struct BearerAuth(String);
impl ureq::Middleware for BearerAuth {
    fn handle(
        &self,
        req: ureq::Request,
        next: ureq::MiddlewareNext,
    ) -> std::result::Result<ureq::Response, ureq::Error> {
        next.handle(req.set("Authorization", &format!("Bearer {}", self.0)))
    }
}

fn load_certs(path: &str) -> Vec<rustls::pki_types::CertificateDer<'static>> {
    std::fs::read(path)
        .ok()
        .map(|d| {
            rustls_pemfile::certs(&mut std::io::BufReader::new(&d[..]))
                .filter_map(Result::ok)
                .collect()
        })
        .unwrap_or_default()
}

/// Build a client TLS config from the environment (CA trust + optional client cert).
/// Returns None when `FLEET_CA` is unset (plain HTTP / default roots).
fn tls_config() -> Option<rustls::ClientConfig> {
    let ca = std::env::var("FLEET_CA").ok()?;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    for c in load_certs(&ca) {
        let _ = roots.add(c);
    }
    let builder = rustls::ClientConfig::builder().with_root_certificates(roots);
    match (
        std::env::var("FLEET_CLIENT_CERT"),
        std::env::var("FLEET_CLIENT_KEY"),
    ) {
        (Ok(cert), Ok(key)) => {
            let key = std::fs::read(&key).ok().and_then(|d| {
                rustls_pemfile::private_key(&mut std::io::BufReader::new(&d[..]))
                    .ok()
                    .flatten()
            })?;
            builder.with_client_auth_cert(load_certs(&cert), key).ok()
        }
        _ => Some(builder.with_no_client_auth()),
    }
}

/// A ureq agent wired for fleet: bearer auth + TLS trust, both from the environment.
pub fn build_agent() -> ureq::Agent {
    let mut b = ureq::AgentBuilder::new();
    if let Ok(t) = std::env::var("FLEET_TOKEN") {
        if !t.is_empty() {
            b = b.middleware(BearerAuth(t));
        }
    }
    if let Some(cfg) = tls_config() {
        b = b.tls_config(Arc::new(cfg));
    }
    b.build()
}

/// Whether a path looks like a readable PEM (used by callers for friendlier errors).
pub fn is_pem(path: &Path) -> bool {
    std::fs::read_to_string(path)
        .map(|s| s.contains("BEGIN"))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_agent_with_and_without_token() {
        // no token -> a plain agent (default roots, no bearer middleware)
        std::env::remove_var("FLEET_TOKEN");
        let _plain = build_agent();
        // with a token -> the BearerAuth middleware branch is wired
        std::env::set_var("FLEET_TOKEN", "secret-tok");
        let _authed = build_agent();
        std::env::remove_var("FLEET_TOKEN");
    }

    #[test]
    fn is_pem_detects_a_pem_file() {
        let dir = std::env::temp_dir().join(format!("fleet-pem-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pem = dir.join("cert.pem");
        std::fs::write(&pem, "-----BEGIN CERTIFICATE-----\nabc\n").unwrap();
        let not = dir.join("other.txt");
        std::fs::write(&not, "just text").unwrap();

        assert!(is_pem(&pem));
        assert!(!is_pem(&not));
        assert!(!is_pem(&dir.join("missing"))); // unreadable -> false
        let _ = std::fs::remove_dir_all(&dir);
    }
}
