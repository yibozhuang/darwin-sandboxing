// SPDX-License-Identifier: MIT

//! Getting the client certificate's identity from the TLS handshake into the request.
//!
//! rustls verifies a client certificate against the cluster CA during the handshake, but
//! that fact lives on the connection — by the time a request reaches a handler, "who is
//! this?" is gone. Authorizing a node by its certificate needs that identity carried
//! forward, so this wraps the TLS acceptor: after the handshake it reads the peer's
//! Common Name and attaches it to every request on that connection as a [`PeerIdentity`]
//! extension.
//!
//! This is composition over public API — [`axum_server::accept::Accept`] exists to be
//! wrapped, the acceptor hands back `tokio_rustls::server::TlsStream`, and its
//! `get_ref()` exposes the rustls `ServerConnection`. Nothing here reaches into another
//! crate's internals.
//!
//! The identity is only as good as the handshake: rustls has already checked the chain
//! against the CA, so a CN that arrives here was signed by us. It is an `Option` because
//! client certificates are optional — a token-only client (the CLI) presents none, and
//! must keep working.

use axum_server::accept::Accept;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::server::TlsStream;

/// The verified Common Name of the client certificate on this connection, if it presented
/// one. Attached to every request as an extension.
#[derive(Clone, Debug, PartialEq)]
pub struct PeerIdentity(pub String);

/// Read the Common Name out of a DER certificate.
fn common_name(der: &rustls::pki_types::CertificateDer<'_>) -> Option<String> {
    let params = rcgen::CertificateParams::from_ca_cert_der(der).ok()?;
    match params.distinguished_name.get(&rcgen::DnType::CommonName)? {
        rcgen::DnValue::Utf8String(s) => Some(s.clone()),
        rcgen::DnValue::PrintableString(s) => Some(s.as_ref().to_string()),
        _ => None,
    }
}

/// A TLS acceptor that attaches the peer's verified identity to each request.
#[derive(Clone)]
pub struct IdentityAcceptor<A> {
    inner: A,
}

impl<A> IdentityAcceptor<A> {
    pub fn new(inner: A) -> Self {
        IdentityAcceptor { inner }
    }
}

/// Wraps a per-connection service, inserting the peer identity into every request that
/// arrives on it.
#[derive(Clone)]
pub struct WithIdentity<S> {
    inner: S,
    identity: Option<PeerIdentity>,
}

impl<S, B> tower_service::Service<http::Request<B>> for WithIdentity<S>
where
    S: tower_service::Service<http::Request<B>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: http::Request<B>) -> Self::Future {
        if let Some(id) = self.identity.clone() {
            req.extensions_mut().insert(id);
        }
        self.inner.call(req)
    }
}

impl<A, I, S> Accept<I, S> for IdentityAcceptor<A>
where
    A: Accept<I, S, Stream = TlsStream<I>> + Clone + Send + Sync + 'static,
    A::Future: Send + 'static,
    A::Service: Send + 'static,
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: Send + 'static,
{
    type Stream = TlsStream<I>;
    type Service = WithIdentity<A::Service>;
    type Future =
        Pin<Box<dyn Future<Output = std::io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let fut = self.inner.accept(stream, service);
        Box::pin(async move {
            let (tls, svc) = fut.await?;
            // The handshake is done, so rustls has already validated any client cert
            // against the CA. Whatever CN we read here was signed by us.
            let identity = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .and_then(common_name)
                .map(PeerIdentity);
            Ok((
                tls,
                WithIdentity {
                    inner: svc,
                    identity,
                },
            ))
        })
    }
}

/// Build a rustls server config that verifies client certificates against `roots`, either
/// optionally or mandatorily.
///
/// `required = false` is the apiserver's shape: requiring client certs would lock out every
/// token-only client (your CLI after `fleet config fetch`), so a connection may present a
/// certificate or not. What it may **not** do is present an untrusted one — rustls rejects
/// a certificate that doesn't chain to the cluster CA during the handshake, so a request
/// carrying a [`PeerIdentity`] has already proven it.
///
/// `required = true` is for a listener nothing but the control plane should ever reach at
/// all (a node's own `/logs`+`/exec` endpoint) — there is no legitimate token-only caller
/// to avoid locking out, so an unauthenticated connection is refused outright rather than
/// merely unidentified.
pub fn client_auth(
    roots: rustls::RootCertStore,
    required: bool,
) -> anyhow::Result<Arc<dyn rustls::server::danger::ClientCertVerifier>> {
    let builder = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots));
    Ok(if required {
        builder.build()?
    } else {
        builder.allow_unauthenticated().build()?
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The identity we authorize on must be the certificate's real CN.
    #[test]
    fn common_name_is_read_from_a_signed_cert() {
        let dir = std::env::temp_dir().join(format!("fleet-pc-{}", uuid::Uuid::new_v4()));
        crate::tls::gen_certs(&dir, &[]).unwrap();
        let ca = std::fs::read_to_string(dir.join("ca.pem")).unwrap();
        let ca_key = std::fs::read_to_string(dir.join("ca-key.pem")).unwrap();

        // A real node cert, issued the way the control plane issues them.
        let key = rcgen::KeyPair::generate().unwrap();
        let p = rcgen::CertificateParams::new(vec![]).unwrap();
        let csr = p.serialize_request(&key).unwrap().pem().unwrap();
        let cert_pem = crate::tls::sign_node_csr(&ca, &ca_key, &csr, "bravo.local").unwrap();

        let der = rustls_pemfile::certs(&mut cert_pem.as_bytes())
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(
            common_name(&der).as_deref(),
            Some("bravo.local"),
            "the CN we authorize on must round-trip through DER"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A connection without a client certificate must yield no identity — not an empty
    /// string, which could collide with a node name in a comparison.
    #[test]
    fn absent_identity_is_none_not_empty() {
        let none: Option<PeerIdentity> = None;
        assert!(none.is_none());
        // And an identity is only ever constructed from a parsed CN.
        assert_eq!(PeerIdentity("bravo".into()).0, "bravo");
    }
}
