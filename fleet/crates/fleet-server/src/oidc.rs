// SPDX-License-Identifier: MIT

//! OIDC bearer-token authentication — the **human** auth path, alongside static tokens and
//! per-node certificates. This is the equivalent of a Kubernetes apiserver's
//! `--oidc-issuer-url`: a caller presents a JWT issued by a trusted identity provider, the
//! control plane validates it against the issuer's published JWKS, and maps the token's
//! group claim to a fleet [`Role`]. The CLI (`fleet login`) and the browser UI both use it;
//! machines that can't do an interactive login keep using static tokens / node certs.
//!
//! Deliberately generic: it knows an *issuer URL*, an *audience*, a *groups claim*, and
//! which groups map to which role — never anything about a particular identity provider.
//!
//! ## Keys are cached, never fetched on the request path
//!
//! [`verify`](Verifier::verify) is synchronous and does no I/O: it reads an in-memory copy
//! of the issuer's signing keys (the JWKS). A background task ([`spawn_refresh`]) fetches
//! and refreshes that copy. So a request is never blocked on the issuer, and the issuer
//! being briefly unreachable only means keys don't *rotate* — tokens signed by keys we
//! already hold keep validating. Until the first fetch lands, `verify` returns `None`
//! (no key to check against is indistinguishable from an untrusted token).

use crate::{Principal, Role};
use std::sync::{Arc, RwLock};

/// How a validated token's claims become a fleet identity. All generic — an issuer, an
/// audience, the name of the claim that carries the caller's groups, and the group→role map.
#[derive(Clone, Debug)]
pub struct OidcConfig {
    /// The issuer URL. Both the discovery root (`<issuer>/.well-known/openid-configuration`)
    /// and the value the token's `iss` claim must equal.
    pub issuer: String,
    /// Acceptable `aud` values (typically the client id registered for fleet). Empty means
    /// the audience is not checked — allowed, but you almost always want at least one.
    pub audiences: Vec<String>,
    /// The claim carrying the caller's groups (an array of strings). Usually `groups`.
    pub groups_claim: String,
    /// Groups whose members are cluster **admins**. Checked first.
    pub admin_groups: Vec<String>,
    /// Groups whose members are read-only **viewers**.
    pub viewer_groups: Vec<String>,
    /// The claim used to name the caller in logs (e.g. `preferred_username`, `email`, `sub`).
    /// Never used for authorization — only for the audit line.
    pub username_claim: String,
}

impl OidcConfig {
    /// The map is inert unless at least one group is bound to a role — otherwise no token
    /// could ever authorize, which is almost certainly a misconfiguration rather than intent.
    pub fn maps_any_group(&self) -> bool {
        !self.admin_groups.is_empty() || !self.viewer_groups.is_empty()
    }
}

/// Validates OIDC bearer tokens against a cached copy of the issuer's JWKS.
pub struct Verifier {
    cfg: OidcConfig,
    http: ureq::Agent,
    /// The issuer's signing keys, refreshed in the background. Empty until the first fetch.
    keys: RwLock<jsonwebtoken::jwk::JwkSet>,
    /// The `jwks_uri` from discovery, cached once resolved.
    jwks_uri: RwLock<Option<String>>,
}

impl Verifier {
    /// A verifier with no keys yet — call [`refresh`](Self::refresh) (or [`spawn_refresh`])
    /// to load them. Constructing this never touches the network, so a control plane can
    /// start even if the issuer is momentarily down.
    pub fn new(cfg: OidcConfig) -> Arc<Self> {
        Arc::new(Verifier {
            cfg,
            http: ureq::agent(),
            keys: RwLock::new(empty_jwks()),
            jwks_uri: RwLock::new(None),
        })
    }

    /// Fetch (and cache) the issuer's JWKS, discovering the `jwks_uri` first if needed.
    /// Blocking network I/O — call from the refresh task, never the request path.
    pub fn refresh(&self) -> Result<(), String> {
        let uri = match self.jwks_uri.read().ok().and_then(|u| u.clone()) {
            Some(u) => u,
            None => {
                let u = self.discover_jwks_uri()?;
                if let Ok(mut w) = self.jwks_uri.write() {
                    *w = Some(u.clone());
                }
                u
            }
        };
        let set: jsonwebtoken::jwk::JwkSet = self
            .http
            .get(&uri)
            .call()
            .map_err(|e| format!("fetching JWKS from {uri}: {e}"))?
            .into_json()
            .map_err(|e| format!("parsing JWKS from {uri}: {e}"))?;
        if let Ok(mut w) = self.keys.write() {
            *w = set;
        }
        Ok(())
    }

    fn discover_jwks_uri(&self) -> Result<String, String> {
        Ok(discover(&self.http, &self.cfg.issuer)?.jwks_uri)
    }

    /// Refresh keys immediately, then every `period`, forever. Errors are logged, not fatal:
    /// a failed refresh leaves the last good keys in place (see the module docs).
    pub fn spawn_refresh(self: Arc<Self>, period: std::time::Duration) {
        tokio::spawn(async move {
            loop {
                let v = self.clone();
                let r = tokio::task::spawn_blocking(move || v.refresh()).await;
                match r {
                    Ok(Ok(())) => tracing::debug!("refreshed OIDC signing keys"),
                    Ok(Err(e)) => tracing::warn!("OIDC key refresh failed: {e}"),
                    Err(e) => tracing::warn!("OIDC key refresh task panicked: {e}"),
                }
                tokio::time::sleep(period).await;
            }
        });
    }

    /// Validate a bearer token and map it to a [`Principal`], or `None` if it is not a valid,
    /// trusted token for a group we recognise. Synchronous and I/O-free — see the module docs.
    pub fn verify(&self, token: &str) -> Option<Principal> {
        self.verify_claims(token).map(|(p, _)| p)
    }

    /// As [`verify`](Self::verify), but also returns the token's validated claims — the
    /// browser callback needs them to check the `nonce` it bound to the login.
    pub fn verify_claims(&self, token: &str) -> Option<(Principal, serde_json::Value)> {
        let header = jsonwebtoken::decode_header(token).ok()?;
        let kid = header.kid?;
        let keys = self.keys.read().ok()?;
        let jwk = keys.find(&kid)?;
        let key = jsonwebtoken::DecodingKey::from_jwk(jwk).ok()?;
        // Derive the signing algorithm from the KEY, not the token header, so a token can't
        // pick a weaker/confused algorithm than the key is meant for.
        let alg = key_algorithm(jwk)?;
        let mut val = jsonwebtoken::Validation::new(alg);
        val.set_issuer(&[self.cfg.issuer.trim_end_matches('/')]);
        if self.cfg.audiences.is_empty() {
            val.validate_aud = false;
        } else {
            val.set_audience(&self.cfg.audiences);
        }
        // `exp` is validated by default; be explicit that it must be present.
        val.set_required_spec_claims(&["exp", "iss"]);
        let data = jsonwebtoken::decode::<serde_json::Value>(token, &key, &val).ok()?;
        let role = self.role_from_claims(&data.claims)?;
        if let Some(who) = data
            .claims
            .get(&self.cfg.username_claim)
            .and_then(|v| v.as_str())
        {
            tracing::debug!(user = who, ?role, "authenticated an OIDC caller");
        }
        Some((
            Principal {
                role,
                namespace: None,
            },
            data.claims,
        ))
    }

    /// The claim naming the caller (for display), if present.
    pub fn username_of(&self, claims: &serde_json::Value) -> Option<String> {
        claims
            .get(&self.cfg.username_claim)
            .and_then(|v| v.as_str())
            .map(String::from)
    }

    /// Map the token's groups to a role: admin wins over viewer; no recognised group → `None`
    /// (an authenticated stranger is not automatically anyone).
    fn role_from_claims(&self, claims: &serde_json::Value) -> Option<Role> {
        let groups: Vec<&str> = claims
            .get(&self.cfg.groups_claim)
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|g| g.as_str()).collect())
            .unwrap_or_default();
        let in_any = |set: &[String]| groups.iter().any(|g| set.iter().any(|s| s == g));
        if in_any(&self.cfg.admin_groups) {
            Some(Role::Admin)
        } else if in_any(&self.cfg.viewer_groups) {
            Some(Role::Viewer)
        } else {
            None
        }
    }
}

/// The subset of an issuer's OIDC discovery document that fleet uses.
#[derive(serde::Deserialize, Clone, Debug)]
pub struct Discovery {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    /// RFC 8628 device-flow endpoint, if the issuer offers it — used by `fleet login`.
    #[serde(default)]
    pub device_authorization_endpoint: Option<String>,
}

/// Fetch and parse `<issuer>/.well-known/openid-configuration`. Blocking network I/O.
pub fn discover(http: &ureq::Agent, issuer: &str) -> Result<Discovery, String> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    http.get(&url)
        .call()
        .map_err(|e| format!("fetching OIDC discovery from {url}: {e}"))?
        .into_json()
        .map_err(|e| format!("parsing OIDC discovery from {url}: {e}"))
}

/// The algorithm a JWK is for. Restricted to the asymmetric families an OIDC issuer signs
/// with; a symmetric or unknown key is refused rather than guessed.
fn key_algorithm(jwk: &jsonwebtoken::jwk::Jwk) -> Option<jsonwebtoken::Algorithm> {
    use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve};
    use jsonwebtoken::Algorithm;
    // Prefer the algorithm the key itself declares, if any.
    if let Some(a) = jwk.common.key_algorithm {
        if let Ok(parsed) = format!("{a:?}").parse::<Algorithm>() {
            return Some(parsed);
        }
    }
    match &jwk.algorithm {
        AlgorithmParameters::RSA(_) => Some(Algorithm::RS256),
        AlgorithmParameters::EllipticCurve(ec) => match ec.curve {
            EllipticCurve::P256 => Some(Algorithm::ES256),
            EllipticCurve::P384 => Some(Algorithm::ES384),
            _ => None,
        },
        _ => None,
    }
}

fn empty_jwks() -> jsonwebtoken::jwk::JwkSet {
    jsonwebtoken::jwk::JwkSet { keys: Vec::new() }
}

#[cfg(test)]
impl Verifier {
    /// A verifier pre-loaded with keys, so a test can exercise [`verify`](Self::verify)
    /// without the network. Production always loads keys via [`refresh`](Self::refresh).
    fn with_keys(cfg: OidcConfig, keys: jsonwebtoken::jwk::JwkSet) -> Self {
        Verifier {
            cfg,
            http: ureq::agent(),
            keys: RwLock::new(keys),
            jwks_uri: RwLock::new(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    use p256::pkcs8::EncodePrivateKey;

    const ISSUER: &str = "https://idp.example";
    const AUD: &str = "fleet";

    /// A throwaway ES256 keypair, returned as (PKCS8 signing key DER, its public JWK). The
    /// private key is generated fresh each run — nothing sensitive is ever committed.
    fn keypair(kid: &str) -> (Vec<u8>, jsonwebtoken::jwk::Jwk) {
        let sk = p256::SecretKey::random(&mut rand_core::OsRng);
        let der = sk.to_pkcs8_der().unwrap().as_bytes().to_vec();
        let point = sk.public_key().to_encoded_point(false);
        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_value(serde_json::json!({
            "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": kid,
            "x": b64(point.x().unwrap()), "y": b64(point.y().unwrap()),
        }))
        .unwrap();
        (der, jwk)
    }

    fn sign(der: &[u8], kid: &str, claims: serde_json::Value) -> String {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some(kid.to_string());
        let key = jsonwebtoken::EncodingKey::from_ec_der(der);
        jsonwebtoken::encode(&header, &claims, &key).unwrap()
    }

    fn now_plus(secs: i64) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            + secs
    }

    fn cfg() -> OidcConfig {
        OidcConfig {
            issuer: ISSUER.into(),
            audiences: vec![AUD.into()],
            groups_claim: "groups".into(),
            admin_groups: vec!["fleet-admins".into()],
            viewer_groups: vec!["fleet-viewers".into()],
            username_claim: "email".into(),
        }
    }

    fn verifier(jwk: jsonwebtoken::jwk::Jwk) -> Verifier {
        Verifier::with_keys(cfg(), jsonwebtoken::jwk::JwkSet { keys: vec![jwk] })
    }

    #[test]
    fn an_admin_group_token_is_admin_and_a_viewer_group_is_viewer() {
        let (pem, jwk) = keypair("k1");
        let v = verifier(jwk);
        let mint = |groups: serde_json::Value| {
            sign(
                &pem,
                "k1",
                serde_json::json!({
                    "iss": ISSUER, "aud": AUD, "exp": now_plus(300),
                    "email": "a@example", "groups": groups
                }),
            )
        };
        assert_eq!(
            v.verify(&mint(serde_json::json!(["fleet-admins"])))
                .map(|p| p.role),
            Some(Role::Admin)
        );
        assert_eq!(
            v.verify(&mint(serde_json::json!(["other", "fleet-viewers"])))
                .map(|p| p.role),
            Some(Role::Viewer)
        );
        // Admin wins when both are present.
        assert_eq!(
            v.verify(&mint(serde_json::json!(["fleet-viewers", "fleet-admins"])))
                .map(|p| p.role),
            Some(Role::Admin)
        );
        // A valid token whose groups map to nothing authorizes no one.
        assert!(v.verify(&mint(serde_json::json!(["strangers"]))).is_none());
        // OIDC callers are cluster-scoped (no namespace).
        assert!(v
            .verify(&mint(serde_json::json!(["fleet-admins"])))
            .unwrap()
            .namespace
            .is_none());
    }

    #[test]
    fn a_token_that_is_expired_wrong_issuer_wrong_audience_or_unsigned_is_refused() {
        let (pem, jwk) = keypair("k1");
        let v = verifier(jwk);
        let base = |over: serde_json::Value| {
            let mut c = serde_json::json!({
                "iss": ISSUER, "aud": AUD, "exp": now_plus(300), "groups": ["fleet-admins"]
            });
            for (k, val) in over.as_object().unwrap() {
                c[k] = val.clone();
            }
            sign(&pem, "k1", c)
        };
        // Well past the default 60s clock-skew leeway.
        assert!(
            v.verify(&base(serde_json::json!({"exp": now_plus(-3600)})))
                .is_none(),
            "expired"
        );
        assert!(
            v.verify(&base(serde_json::json!({"iss": "https://evil.example"})))
                .is_none(),
            "wrong issuer"
        );
        assert!(
            v.verify(&base(serde_json::json!({"aud": "someone-else"})))
                .is_none(),
            "wrong audience"
        );

        // Signed by a DIFFERENT key than the one we publish: the signature can't verify.
        let (other_pem, _) = keypair("k1");
        let forged = sign(
            &other_pem,
            "k1",
            serde_json::json!({"iss": ISSUER, "aud": AUD, "exp": now_plus(300), "groups": ["fleet-admins"]}),
        );
        assert!(
            v.verify(&forged).is_none(),
            "a bad signature must be refused"
        );

        // A token naming a kid we don't hold: nothing to check it against.
        let unknown_kid = sign(
            &pem,
            "k2",
            serde_json::json!({"iss": ISSUER, "aud": AUD, "exp": now_plus(300), "groups": ["fleet-admins"]}),
        );
        assert!(
            v.verify(&unknown_kid).is_none(),
            "an unknown key id must be refused"
        );
    }

    #[test]
    fn garbage_is_not_a_token() {
        let (_, jwk) = keypair("k1");
        let v = verifier(jwk);
        assert!(v.verify("not.a.jwt").is_none());
        assert!(v.verify("").is_none());
    }

    #[test]
    fn a_verifier_with_no_keys_authorizes_no_one() {
        let (pem, _) = keypair("k1");
        let v = Verifier::with_keys(cfg(), empty_jwks());
        let t = sign(
            &pem,
            "k1",
            serde_json::json!({"iss": ISSUER, "aud": AUD, "exp": now_plus(300), "groups": ["fleet-admins"]}),
        );
        assert!(v.verify(&t).is_none(), "no cached key yet -> no trust");
    }
}
