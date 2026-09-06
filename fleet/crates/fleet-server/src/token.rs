// SPDX-License-Identifier: MIT

//! Cluster tokens that carry their own trust anchor.
//!
//! A token looks like `flt_<role>_<ca-fingerprint>_<secret>`, e.g.
//! `flt_node_1a2b3c4d5e6f7a8b_hZ9…`. Embedding the CA fingerprint solves the bootstrap
//! chicken-and-egg: a brand-new node has no CA on disk, so it cannot verify the control
//! plane's HTTPS certificate — but it can fetch the CA over an unverified connection and
//! then check that CA against the fingerprint already inside the token it was given. If
//! they match, the CA is genuine and every later call is fully verified. No
//! trust-on-first-use, and no second (SSH) trust path.
//!
//! The secret is the actual bearer credential; the fingerprint is not a secret.

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

/// What a token authorizes its holder to be.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TokenRole {
    /// Cluster admin — the human/CLI credential.
    Admin,
    /// A node agent (see `Role::Node`): reads state, reports its own; never deletes.
    Node,
}

impl TokenRole {
    fn as_str(&self) -> &'static str {
        match self {
            TokenRole::Admin => "admin",
            TokenRole::Node => "node",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        match s {
            "admin" => Some(TokenRole::Admin),
            "node" => Some(TokenRole::Node),
            _ => None,
        }
    }
}

/// A parsed cluster token.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Token {
    pub role: TokenRole,
    /// First 16 hex chars of the CA certificate's SHA-256 (over its DER bytes).
    pub ca_fingerprint: String,
    pub secret: String,
}

/// SHA-256 of a CA certificate's DER bytes, truncated to 16 hex chars — short enough to
/// paste in a token, long enough (64 bits) that forging a colliding CA isn't practical.
pub fn ca_fingerprint(ca_pem: &str) -> Result<String> {
    let der = rustls_pemfile::certs(&mut ca_pem.as_bytes())
        .next()
        .context("no certificate in CA PEM")?
        .context("parsing CA PEM")?;
    let mut h = Sha256::new();
    h.update(&der);
    Ok(h.finalize().iter().fold(String::new(), |mut s, b| {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
        s
    })[..16]
        .to_string())
}

impl Token {
    /// Mint a fresh token for `role`, pinned to the CA in `ca_pem`.
    pub fn mint(role: TokenRole, ca_pem: &str) -> Result<Self> {
        Ok(Token {
            role,
            ca_fingerprint: ca_fingerprint(ca_pem)?,
            // uuid v4 is 122 bits of randomness from the OS CSPRNG — plenty for a bearer
            // secret, and already a workspace dependency.
            secret: uuid::Uuid::new_v4().simple().to_string(),
        })
    }

    pub fn parse(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.trim().split('_').collect();
        match parts.as_slice() {
            ["flt", role, fp, secret] if !fp.is_empty() && !secret.is_empty() => {
                let role = TokenRole::parse(role)
                    .with_context(|| format!("unknown token role '{role}'"))?;
                Ok(Token {
                    role,
                    ca_fingerprint: fp.to_string(),
                    secret: secret.to_string(),
                })
            }
            _ => bail!("malformed token (want flt_<role>_<ca-fingerprint>_<secret>)"),
        }
    }

    /// Verify a CA PEM really is the one this token was minted against.
    pub fn verify_ca(&self, ca_pem: &str) -> Result<()> {
        let actual = ca_fingerprint(ca_pem)?;
        if actual != self.ca_fingerprint {
            bail!(
                "CA fingerprint mismatch: token pins {}, server offered {} — \
                 refusing to trust this control plane",
                self.ca_fingerprint,
                actual
            );
        }
        Ok(())
    }
}

impl std::fmt::Display for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "flt_{}_{}_{}",
            self.role.as_str(),
            self.ca_fingerprint,
            self.secret
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A throwaway CA PEM for tests.
    fn ca_pem() -> String {
        let dir = std::env::temp_dir().join(format!("fleet-tok-{}", uuid::Uuid::new_v4()));
        crate::tls::gen_certs(&dir, &[]).unwrap();
        let pem = std::fs::read_to_string(dir.join("ca.pem")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        pem
    }

    #[test]
    fn mint_roundtrips_through_parse() {
        let ca = ca_pem();
        for role in [TokenRole::Admin, TokenRole::Node] {
            let t = Token::mint(role, &ca).unwrap();
            let s = t.to_string();
            assert!(s.starts_with(match role {
                TokenRole::Admin => "flt_admin_",
                TokenRole::Node => "flt_node_",
            }));
            assert_eq!(Token::parse(&s).unwrap(), t, "round-trip");
        }
    }

    #[test]
    fn fingerprint_is_stable_and_ca_specific() {
        let (a, b) = (ca_pem(), ca_pem());
        assert_eq!(ca_fingerprint(&a).unwrap(), ca_fingerprint(&a).unwrap());
        assert_eq!(ca_fingerprint(&a).unwrap().len(), 16);
        assert_ne!(
            ca_fingerprint(&a).unwrap(),
            ca_fingerprint(&b).unwrap(),
            "different CAs -> different fingerprints"
        );
    }

    #[test]
    fn verify_ca_accepts_its_own_and_rejects_an_impostor() {
        let (real, impostor) = (ca_pem(), ca_pem());
        let t = Token::mint(TokenRole::Node, &real).unwrap();
        assert!(t.verify_ca(&real).is_ok(), "the CA it was minted against");
        // The whole point: a different CA (e.g. a MITM's) must be refused.
        let err = t.verify_ca(&impostor).unwrap_err().to_string();
        assert!(err.contains("mismatch"), "got: {err}");
    }

    #[test]
    fn secrets_are_unique_per_mint() {
        let ca = ca_pem();
        let (a, b) = (
            Token::mint(TokenRole::Node, &ca).unwrap(),
            Token::mint(TokenRole::Node, &ca).unwrap(),
        );
        assert_ne!(a.secret, b.secret);
        assert_eq!(a.ca_fingerprint, b.ca_fingerprint, "same CA");
    }

    #[test]
    fn rejects_malformed_tokens() {
        for bad in [
            "",
            "nope",
            "flt_admin",
            "flt_admin_fp",      // no secret
            "flt_wizard_fp_sec", // unknown role
            "xxx_admin_fp_sec",  // wrong prefix
            "flt_admin__sec",    // empty fingerprint
            "flt_admin_fp_",     // empty secret
        ] {
            assert!(Token::parse(bad).is_err(), "`{bad}` should not parse");
        }
    }
}
