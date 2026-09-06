// SPDX-License-Identifier: MIT

//! The bootstrap endpoint: how a brand-new node or CLI learns to trust this cluster.
//!
//! `GET /bootstrap` returns the cluster's CA certificate and its advertised address.
//! It is **open (unauthenticated) on purpose**: a CA certificate is public key material
//! — the apiserver already hands the same chain to anyone who opens a TLS connection —
//! so serving it leaks nothing. The secret half of the handshake (the bearer token)
//! stays on the client.
//!
//! That asymmetry is what makes the bootstrap safe. The client cannot verify the
//! server's certificate before it owns the CA, so it fetches the CA over an *unverified*
//! connection — sending no credentials — then checks that CA against the fingerprint
//! baked into its token ([`crate::token`]). Only once the CA is proven genuine does it
//! store the config and send the token over a fully verified connection. A MITM can
//! serve its own CA, but it can't make that CA match the fingerprint, so the client
//! aborts before any secret is exposed.

use axum::{extract::State, Json, Router};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// What `GET /bootstrap` returns. Public information only.
#[derive(Serialize, Deserialize, Clone)]
pub struct BootstrapInfo {
    /// The cluster CA, PEM-encoded — verify it against your token's fingerprint.
    pub ca_pem: String,
    /// The address clients should use for this control plane (e.g.
    /// `https://alpha.local:7070`).
    pub server: String,
}

/// A router serving `GET /bootstrap`, to merge into the apiserver.
pub fn router(info: BootstrapInfo) -> Router {
    Router::new()
        .route("/bootstrap", axum::routing::get(get_bootstrap))
        .with_state(Arc::new(info))
}

async fn get_bootstrap(State(info): State<Arc<BootstrapInfo>>) -> Json<BootstrapInfo> {
    Json((*info).clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::{Token, TokenRole};

    #[tokio::test]
    async fn bootstrap_serves_ca_and_a_token_can_verify_it() {
        let dir = std::env::temp_dir().join(format!("fleet-bs-{}", uuid::Uuid::new_v4()));
        crate::tls::gen_certs(&dir, &["alpha.local".into()]).unwrap();
        let ca_pem = std::fs::read_to_string(dir.join("ca.pem")).unwrap();

        let info = BootstrapInfo {
            ca_pem: ca_pem.clone(),
            server: "https://alpha.local:7070".into(),
        };
        // The handler returns exactly the public CA + address...
        let out = get_bootstrap(State(Arc::new(info))).await.0;
        assert_eq!(out.server, "https://alpha.local:7070");
        assert!(out.ca_pem.contains("BEGIN CERTIFICATE"));
        // ...and a token minted from that CA accepts what the endpoint served, which is
        // the check that makes the unverified first fetch safe.
        let t = Token::mint(TokenRole::Node, &ca_pem).unwrap();
        assert!(t.verify_ca(&out.ca_pem).is_ok());

        // A token from a *different* cluster must reject this CA (MITM / wrong cluster).
        let other = std::env::temp_dir().join(format!("fleet-bs2-{}", uuid::Uuid::new_v4()));
        crate::tls::gen_certs(&other, &[]).unwrap();
        let other_ca = std::fs::read_to_string(other.join("ca.pem")).unwrap();
        let foreign = Token::mint(TokenRole::Node, &other_ca).unwrap();
        assert!(foreign.verify_ca(&out.ca_pem).is_err(), "must not trust");

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&other);
    }
}
