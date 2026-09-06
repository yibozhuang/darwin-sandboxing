// SPDX-License-Identifier: MIT

//! `fleet login` — sign the CLI in with OIDC, the human-auth path for the command line.
//!
//! This is the CLI counterpart of the browser login: instead of a static `flt_admin_…`
//! token, an operator authenticates as themselves against the cluster's identity provider
//! and the CLI carries the resulting **id_token** as its bearer — exactly how `kubectl`
//! works with an OIDC plugin. The control plane validates it the same way it validates any
//! OIDC bearer (see `fleet_server::oidc`).
//!
//! It uses the **device authorization grant** (RFC 8628): the CLI prints a URL and a short
//! code, you approve it in any browser, and the CLI polls for the token. That works over
//! SSH with no localhost redirect — the case a fleet CLI is usually in. The client is
//! **public** (no secret): the device flow needs none, and a secret in a CLI would not be
//! one anyway.
//!
//! The id_token replaces `token` in `~/.fleet/config.toml`; every later command sends it.
//! When it expires the next command gets a 401 — run `fleet login` again.

use anyhow::{anyhow, bail, Context, Result};
use std::time::{Duration, Instant};

/// What the token endpoint told us on one poll of the device flow.
enum Poll {
    /// The token is ours — here is the id_token.
    Token(String),
    /// Keep waiting (`authorization_pending`), optionally slowing down (`slow_down`).
    Pending { slow_down: bool },
    /// A terminal error (`access_denied`, `expired_token`, or anything unrecognised).
    Failed(String),
}

/// Classify a token-endpoint response body during device-flow polling. Pure, so the state
/// machine is testable without an issuer. Per RFC 8628 §3.5 the pending/slow-down cases
/// arrive as OAuth `error` codes with an HTTP 400.
fn classify(body: &serde_json::Value) -> Poll {
    if let Some(tok) = body.get("id_token").and_then(|v| v.as_str()) {
        return Poll::Token(tok.to_string());
    }
    match body.get("error").and_then(|v| v.as_str()) {
        Some("authorization_pending") => Poll::Pending { slow_down: false },
        Some("slow_down") => Poll::Pending { slow_down: true },
        Some(e) => Poll::Failed(e.to_string()),
        None => Poll::Failed("token response had neither id_token nor error".into()),
    }
}

/// Run the device flow against `issuer` as `client_id`, returning the id_token. Blocking.
fn device_flow(issuer: &str, client_id: &str, scopes: &str) -> Result<String> {
    let http = ureq::agent();
    let disc = fleet_server::oidc::discover(&http, issuer).map_err(|e| anyhow!(e))?;
    let device_endpoint = disc.device_authorization_endpoint.ok_or_else(|| {
        anyhow!(
            "the issuer does not advertise a device_authorization_endpoint, so `fleet login` \
             cannot use the device flow against it"
        )
    })?;

    // 1. Ask for a device + user code.
    let auth: serde_json::Value = http
        .post(&device_endpoint)
        .send_form(&[("client_id", client_id), ("scope", scopes)])
        .context("requesting a device code")?
        .into_json()
        .context("parsing the device-authorization response")?;
    let device_code = auth
        .get("device_code")
        .and_then(|v| v.as_str())
        .context("no device_code in the response")?
        .to_string();
    let user_code = auth.get("user_code").and_then(|v| v.as_str()).unwrap_or("");
    let verify = auth
        .get("verification_uri_complete")
        .or_else(|| auth.get("verification_uri"))
        .and_then(|v| v.as_str())
        .context("no verification_uri in the response")?;
    let mut interval = auth.get("interval").and_then(|v| v.as_u64()).unwrap_or(5);
    let expires_in = auth
        .get("expires_in")
        .and_then(|v| v.as_u64())
        .unwrap_or(300);

    // 2. Tell the operator where to go.
    eprintln!("\nTo sign in, open:\n\n    {verify}\n");
    if !user_code.is_empty() {
        eprintln!("and enter the code:  {user_code}\n");
    }
    eprintln!("Waiting for approval…");

    // 3. Poll the token endpoint until approved, denied, or expired.
    let deadline = Instant::now() + Duration::from_secs(expires_in);
    loop {
        if Instant::now() >= deadline {
            bail!("the login request expired before it was approved");
        }
        std::thread::sleep(Duration::from_secs(interval));
        // A 400 carries the pending/slow_down signal in its JSON body, so read the body
        // regardless of status rather than treating 400 as a hard error.
        let body: serde_json::Value = match http.post(&disc.token_endpoint).send_form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", &device_code),
            ("client_id", client_id),
        ]) {
            Ok(r) => r.into_json().context("parsing a token-poll response")?,
            Err(ureq::Error::Status(_, r)) => r
                .into_json()
                .context("parsing a token-poll error response")?,
            Err(e) => return Err(e).context("polling for the token"),
        };
        match classify(&body) {
            Poll::Token(t) => return Ok(t),
            Poll::Pending { slow_down } => {
                if slow_down {
                    interval += 5;
                }
            }
            Poll::Failed(e) => bail!("login was not completed: {e}"),
        }
    }
}

/// `fleet login`: resolve the issuer/client (from flags or the saved config), run the
/// device flow, and store the id_token as the CLI's bearer in `~/.fleet/config.toml`.
pub fn run(issuer: Option<String>, client_id: Option<String>, scopes: &str) -> Result<()> {
    let mut cfg = crate::config::Config::load().ok_or_else(|| {
        anyhow!(
            "no cluster config yet — run `fleet config fetch --server <url> --token <token>` \
             first, so the CLI knows which control plane to talk to"
        )
    })?;
    // Flags win; otherwise fall back to what a previous `fleet login` saved.
    let issuer = issuer
        .or_else(|| cfg.oidc_issuer.clone())
        .context("no --oidc-issuer given and none saved; pass it once and it is remembered")?;
    let client_id = client_id
        .or_else(|| cfg.oidc_client_id.clone())
        .context("no --oidc-client-id given and none saved; pass it once and it is remembered")?;

    let id_token = device_flow(&issuer, &client_id, scopes)?;

    cfg.token = id_token;
    cfg.oidc_issuer = Some(issuer);
    cfg.oidc_client_id = Some(client_id);
    cfg.save().context("saving the signed-in config")?;
    eprintln!("Signed in. The CLI now authenticates as you.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_token_response_yields_the_id_token() {
        match classify(&json!({ "id_token": "abc.def.ghi", "access_token": "x" })) {
            Poll::Token(t) => assert_eq!(t, "abc.def.ghi"),
            _ => panic!("expected a token"),
        }
    }

    #[test]
    fn pending_and_slow_down_keep_polling() {
        assert!(matches!(
            classify(&json!({ "error": "authorization_pending" })),
            Poll::Pending { slow_down: false }
        ));
        assert!(matches!(
            classify(&json!({ "error": "slow_down" })),
            Poll::Pending { slow_down: true }
        ));
    }

    #[test]
    fn a_terminal_error_stops_the_flow() {
        assert!(matches!(
            classify(&json!({ "error": "access_denied" })),
            Poll::Failed(_)
        ));
        assert!(matches!(
            classify(&json!({ "error": "expired_token" })),
            Poll::Failed(_)
        ));
    }

    #[test]
    fn a_response_with_neither_is_a_failure_not_a_hang() {
        assert!(matches!(
            classify(&json!({ "foo": "bar" })),
            Poll::Failed(_)
        ));
    }
}
