// SPDX-License-Identifier: MIT

//! Browser session auth — the **backend-for-frontend (BFF)**. The control plane, which
//! already serves the dashboard, runs the OIDC Authorization Code flow *itself*: the browser
//! is redirected to the identity provider, comes back to `/auth/callback`, and leaves holding
//! only an **HttpOnly session cookie**. The OIDC token is exchanged and validated server-side
//! and never reaches the browser.
//!
//! This is how a normal web app (e.g. a typical OIDC-enabled dashboard) does it, and it is
//! deliberately *not* the API server's job in the Kubernetes sense — but fleet already chose
//! to serve its UI from the control plane, so the login that guards that UI lives here too.
//! The CLI is unaffected: it authenticates with a bearer token (see [`crate::oidc`]); only
//! the browser gets the cookie treatment.
//!
//! Routes (all outside `/api/v1`, so none appears in the OpenAPI spec):
//! ```text
//! GET  /auth/login     -> redirect to the issuer (PKCE + state + nonce in a signed cookie)
//! GET  /auth/callback  -> exchange the code, validate the id_token, set the session cookie
//! POST /auth/logout    -> clear the session cookie
//! GET  /auth/me        -> { user, role } for the SPA, or 401
//! ```
//!
//! The session cookie is a short-lived HS256 JWT this control plane signs with a per-process
//! key ([`Session`]); the auth middleware verifies it exactly as it verifies a bearer token
//! (see `AuthConfig`). A control-plane restart rotates the key, which simply asks browsers to
//! log in again — acceptable for a dashboard, and it keeps sessions stateless (nothing to
//! replicate or persist).

use crate::oidc::Verifier;
use crate::{Principal, Role};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{Arc, RwLock};

/// How the control plane reaches the issuer as an OIDC *client* (a confidential client — it
/// holds a secret). The issuer/JWKS side lives in [`crate::oidc`]; this is the login side.
#[derive(Clone, Debug)]
pub struct WebAuthConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// Where the issuer sends the browser back — must be registered with the issuer, and is
    /// this control plane's public URL + `/auth/callback`.
    pub redirect_url: String,
    /// Space-separated OIDC scopes. `openid` is required; the rest fetch identity/groups.
    pub scopes: String,
}

impl Default for WebAuthConfig {
    fn default() -> Self {
        WebAuthConfig {
            issuer: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            redirect_url: String::new(),
            scopes: "openid profile email groups".into(),
        }
    }
}

/// The per-process key that signs the browser's session cookie (and the short login-flow
/// cookie). Shared between the login handlers, which mint, and the auth middleware, which
/// verifies. See the module docs for why a restart rotating this key is fine.
pub struct Session {
    key: [u8; 32],
    ttl_secs: i64,
}

#[derive(Serialize, Deserialize)]
struct SessionClaims {
    sub: String,
    role: String,
    exp: i64,
}

#[derive(Serialize, Deserialize)]
struct TxClaims {
    state: String,
    nonce: String,
    cv: String,
    exp: i64,
}

impl Session {
    /// A session signer with a fresh random key. `ttl_secs` is how long a login lasts.
    pub fn new(ttl_secs: i64) -> Arc<Self> {
        // 256 bits from the OS CSPRNG (two v4 UUIDs), the same source the token minter uses.
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        key[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        Arc::new(Session { key, ttl_secs })
    }

    fn enc<T: Serialize>(&self, claims: &T) -> String {
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            claims,
            &jsonwebtoken::EncodingKey::from_secret(&self.key),
        )
        .expect("HS256 signing of an internal claim set cannot fail")
    }

    fn dec<T: for<'de> Deserialize<'de>>(&self, jwt: &str) -> Option<T> {
        let mut val = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
        // Internal cookie: no audience/issuer, just expiry.
        val.validate_aud = false;
        val.set_required_spec_claims(&["exp"]);
        jsonwebtoken::decode::<T>(
            jwt,
            &jsonwebtoken::DecodingKey::from_secret(&self.key),
            &val,
        )
        .ok()
        .map(|d| d.claims)
    }

    /// Mint the session cookie's value for an authenticated caller.
    fn mint(&self, sub: &str, role: Role) -> String {
        self.enc(&SessionClaims {
            sub: sub.to_string(),
            role: role_str(role).to_string(),
            exp: now() + self.ttl_secs,
        })
    }

    /// Verify a session cookie and recover its principal. Used by the auth middleware.
    pub fn verify(&self, jwt: &str) -> Option<Principal> {
        let c: SessionClaims = self.dec(jwt)?;
        Some(Principal {
            role: role_from_str(&c.role)?,
            namespace: None,
        })
    }

    /// The display name stored in a session cookie, if valid.
    pub fn subject(&self, jwt: &str) -> Option<(String, Role)> {
        let c: SessionClaims = self.dec(jwt)?;
        Some((c.sub, role_from_str(&c.role)?))
    }

    // The short-lived login-flow cookie carries the CSRF `state`, the id_token `nonce`, and
    // the PKCE code verifier from `/auth/login` to `/auth/callback`.
    fn mint_tx(&self, state: &str, nonce: &str, cv: &str) -> String {
        self.enc(&TxClaims {
            state: state.to_string(),
            nonce: nonce.to_string(),
            cv: cv.to_string(),
            exp: now() + 600,
        })
    }
    fn verify_tx(&self, jwt: &str) -> Option<TxClaims> {
        self.dec(jwt)
    }
}

fn role_str(r: Role) -> &'static str {
    match r {
        Role::Admin => "admin",
        Role::Viewer => "viewer",
        Role::Node => "node",
    }
}
fn role_from_str(s: &str) -> Option<Role> {
    match s {
        "admin" => Some(Role::Admin),
        "viewer" => Some(Role::Viewer),
        "node" => Some(Role::Node),
        _ => None,
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Shared login state, cheap to clone (all `Arc`/`ureq::Agent`).
#[derive(Clone)]
pub struct WebAuth(Arc<Inner>);

struct Inner {
    cfg: WebAuthConfig,
    verifier: Arc<Verifier>,
    session: Arc<Session>,
    http: ureq::Agent,
    /// Discovered authorization/token endpoints, cached on first use.
    endpoints: RwLock<Option<crate::oidc::Discovery>>,
}

impl WebAuth {
    pub fn new(cfg: WebAuthConfig, verifier: Arc<Verifier>, session: Arc<Session>) -> Self {
        WebAuth(Arc::new(Inner {
            cfg,
            verifier,
            session,
            http: ureq::agent(),
            endpoints: RwLock::new(None),
        }))
    }

    fn endpoints(&self) -> Result<crate::oidc::Discovery, String> {
        if let Some(d) = self.0.endpoints.read().ok().and_then(|g| g.clone()) {
            return Ok(d);
        }
        let d = crate::oidc::discover(&self.0.http, &self.0.cfg.issuer)?;
        if let Ok(mut w) = self.0.endpoints.write() {
            *w = Some(d.clone());
        }
        Ok(d)
    }
}

/// The `/auth/*` routes. Merge into the control plane's router alongside the API.
pub fn router(state: WebAuth) -> Router {
    Router::new()
        .route("/auth/login", get(login))
        .route("/auth/callback", get(callback))
        .route("/auth/logout", post(logout))
        .route("/auth/me", get(me))
        .with_state(state)
}

/// The browser's session cookie name. Public so the auth middleware reads the same name.
pub const SESSION_COOKIE: &str = "fleet_session";
const TX_COOKIE: &str = "fleet_oidc_tx";

async fn login(State(st): State<WebAuth>) -> Response {
    let st2 = st.clone();
    let ep = match tokio::task::spawn_blocking(move || st2.endpoints()).await {
        Ok(Ok(ep)) => ep,
        Ok(Err(e)) => {
            tracing::warn!("browser login: OIDC discovery failed: {e}");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                format!("identity provider is not reachable: {e}"),
            )
                .into_response();
        }
        Err(e) => {
            tracing::warn!("browser login: discovery task join error: {e}");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "identity provider discovery failed",
            )
                .into_response();
        }
    };
    let state = rand_token();
    let nonce = rand_token();
    let cv = format!("{}{}", rand_token(), rand_token());
    let challenge = pkce_challenge(&cv);
    let tx = st.0.session.mint_tx(&state, &nonce, &cv);

    let url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}\
         &code_challenge={}&code_challenge_method=S256",
        ep.authorization_endpoint,
        enc(&st.0.cfg.client_id),
        enc(&st.0.cfg.redirect_url),
        enc(&st.0.cfg.scopes),
        enc(&state),
        enc(&nonce),
        challenge,
    );
    // The login-flow cookie is scoped to /auth and lives only minutes.
    redirect(&url, &[set_cookie(TX_COOKIE, &tx, "/auth", 600)])
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn callback(
    State(st): State<WebAuth>,
    Query(q): Query<CallbackQuery>,
    headers: HeaderMap,
) -> Response {
    if let Some(e) = q.error {
        return (StatusCode::BAD_REQUEST, format!("login was refused: {e}")).into_response();
    }
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return (StatusCode::BAD_REQUEST, "missing code/state").into_response();
    };
    // Recover and validate what /auth/login stashed.
    let Some(tx) = cookie(&headers, TX_COOKIE).and_then(|c| st.0.session.verify_tx(&c)) else {
        return (StatusCode::BAD_REQUEST, "missing or invalid login state").into_response();
    };
    if tx.state != state {
        return (StatusCode::BAD_REQUEST, "state mismatch").into_response();
    }

    let ep = match st.endpoints() {
        Ok(ep) => ep,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "identity provider is not reachable",
            )
                .into_response()
        }
    };

    // Exchange the code for tokens (blocking HTTP off the async runtime).
    let (http, cfg, cv) = (st.0.http.clone(), st.0.cfg.clone(), tx.cv.clone());
    let redirect_uri = cfg.redirect_url.clone();
    let exchanged = tokio::task::spawn_blocking(move || {
        http.post(&ep.token_endpoint)
            .send_form(&[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", &redirect_uri),
                ("client_id", &cfg.client_id),
                ("client_secret", &cfg.client_secret),
                ("code_verifier", &cv),
            ])
            .map_err(|e| e.to_string())
            .and_then(|r| {
                r.into_json::<serde_json::Value>()
                    .map_err(|e| e.to_string())
            })
    })
    .await;
    let body = match exchanged {
        Ok(Ok(b)) => b,
        _ => return (StatusCode::BAD_GATEWAY, "token exchange failed").into_response(),
    };
    let Some(id_token) = body.get("id_token").and_then(|v| v.as_str()) else {
        return (StatusCode::BAD_GATEWAY, "no id_token in token response").into_response();
    };

    // Validate the id_token exactly as any OIDC bearer, and bind it to this login via nonce.
    let Some((principal, claims)) = st.0.verifier.verify_claims(id_token) else {
        return (
            StatusCode::FORBIDDEN,
            "id_token failed validation or maps to no role",
        )
            .into_response();
    };
    if claims.get("nonce").and_then(|v| v.as_str()) != Some(tx.nonce.as_str()) {
        return (StatusCode::BAD_REQUEST, "nonce mismatch").into_response();
    }
    let sub =
        st.0.verifier
            .username_of(&claims)
            .unwrap_or_else(|| "user".into());
    let session = st.0.session.mint(&sub, principal.role);

    // Land the browser back on the dashboard, holding only the session cookie; clear the tx.
    redirect(
        "/",
        &[
            set_cookie(SESSION_COOKIE, &session, "/", st.0.session.ttl_secs),
            clear_cookie(TX_COOKIE, "/auth"),
        ],
    )
}

async fn logout() -> Response {
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        clear_cookie(SESSION_COOKIE, "/").parse().unwrap(),
    );
    resp
}

async fn me(State(st): State<WebAuth>, headers: HeaderMap) -> Response {
    match cookie(&headers, SESSION_COOKIE).and_then(|c| st.0.session.subject(&c)) {
        Some((user, role)) => {
            Json(serde_json::json!({ "user": user, "role": role_str(role) })).into_response()
        }
        None => (StatusCode::UNAUTHORIZED, "not logged in").into_response(),
    }
}

// ---- small helpers: cookies, redirect, PKCE, random, percent-encoding ----

fn redirect(location: &str, cookies: &[String]) -> Response {
    let mut b = Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, location);
    for c in cookies {
        b = b.header(header::SET_COOKIE, c);
    }
    b.body(axum::body::Body::empty())
        .expect("a redirect response is always well-formed")
}

fn set_cookie(name: &str, value: &str, path: &str, max_age: i64) -> String {
    format!("{name}={value}; HttpOnly; Secure; SameSite=Lax; Path={path}; Max-Age={max_age}")
}
fn clear_cookie(name: &str, path: &str) -> String {
    format!("{name}=; HttpOnly; Secure; SameSite=Lax; Path={path}; Max-Age=0")
}

/// Read one cookie's value out of the request's `Cookie` header.
fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let pair = pair.trim();
        if let Some(v) = pair.strip_prefix(name).and_then(|r| r.strip_prefix('=')) {
            return Some(v.to_string());
        }
    }
    None
}

/// The PKCE S256 challenge for a verifier: base64url(sha256(verifier)), no padding.
fn pkce_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    b64url(&digest)
}

fn b64url(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// 122 bits of OS randomness as hex — for `state`, `nonce`, and PKCE-verifier halves.
fn rand_token() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Percent-encode a query-parameter value (encode everything not unreserved).
fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_cookie_round_trips_to_its_principal() {
        let s = Session::new(3600);
        let jwt = s.mint("alice@example", Role::Admin);
        assert_eq!(s.verify(&jwt).unwrap().role, Role::Admin);
        assert_eq!(s.subject(&jwt).unwrap().0, "alice@example");
        // A viewer round-trips as a viewer.
        let v = s.mint("bob@example", Role::Viewer);
        assert_eq!(s.verify(&v).unwrap().role, Role::Viewer);
    }

    #[test]
    fn a_cookie_signed_by_another_key_is_refused() {
        let a = Session::new(3600);
        let b = Session::new(3600);
        let jwt = a.mint("alice", Role::Admin);
        assert!(b.verify(&jwt).is_none(), "a different key must not verify");
    }

    #[test]
    fn an_expired_session_is_refused() {
        // ttl in the past -> already expired (well beyond the 60s leeway).
        let s = Session::new(-3600);
        let jwt = s.mint("alice", Role::Admin);
        assert!(
            s.verify(&jwt).is_none(),
            "an expired session must not verify"
        );
    }

    #[test]
    fn garbage_is_not_a_session() {
        let s = Session::new(3600);
        assert!(s.verify("nonsense").is_none());
        assert!(s.subject("").is_none());
    }

    #[test]
    fn pkce_matches_the_rfc7636_test_vector() {
        // RFC 7636, Appendix B.
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn the_tx_cookie_carries_the_flow_secrets() {
        let s = Session::new(3600);
        let jwt = s.mint_tx("state123", "nonce456", "verifier789");
        let tx = s.verify_tx(&jwt).unwrap();
        assert_eq!(
            (tx.state.as_str(), tx.nonce.as_str(), tx.cv.as_str()),
            ("state123", "nonce456", "verifier789")
        );
    }

    #[test]
    fn query_values_are_percent_encoded() {
        assert_eq!(
            enc("openid profile email groups"),
            "openid%20profile%20email%20groups"
        );
        assert_eq!(
            enc("https://cp/auth/callback"),
            "https%3A%2F%2Fcp%2Fauth%2Fcallback"
        );
    }
}
