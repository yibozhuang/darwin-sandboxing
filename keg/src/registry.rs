// SPDX-License-Identifier: MIT

//! Pure-Rust OCI Distribution v2 client (ureq + rustls). No shell-out.
//!
//! Implements the bits we need: parse an image reference, the `Www-Authenticate`
//! Bearer token flow, and blob/manifest GET (pull) + PUT/POST (push). Credentials
//! (for private repos / push) are passed in by the caller — never hard-coded.

use anyhow::{bail, Context, Result};
use std::io::Read;

pub const ACCEPT_MANIFESTS: &str = "application/vnd.oci.image.manifest.v1+json, \
     application/vnd.oci.image.index.v1+json, \
     application/vnd.docker.distribution.manifest.v2+json, \
     application/vnd.docker.distribution.manifest.list.v2+json";

/// Upload chunk size for streamed blob pushes.
const CHUNK_SIZE: usize = 8 * 1024 * 1024;

/// Read up to `buf.len()` bytes, looping over short reads until full or EOF.
fn read_full(f: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = f.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

#[derive(Debug, PartialEq)]
pub struct Reference {
    pub registry: String,
    pub repository: String,
    pub tag: String,
}

/// Parse `host/repo:tag`; a bare name defaults to the standard registry.
pub fn parse_reference(s: &str) -> Reference {
    // Split off the tag (a ':' not followed by a '/').
    let (name, tag) = match s.rsplit_once(':') {
        Some((n, t)) if !t.contains('/') => (n, t.to_string()),
        _ => (s, "latest".to_string()),
    };
    // Decide whether the first path segment is a registry host.
    let (registry, repository) = match name.split_once('/') {
        Some((host, rest)) if host.contains('.') || host.contains(':') || host == "localhost" => {
            (host.to_string(), rest.to_string())
        }
        _ => {
            let repo = if name.contains('/') {
                name.to_string()
            } else {
                format!("library/{name}")
            };
            ("registry-1.docker.io".to_string(), repo)
        }
    };
    let registry = match registry.as_str() {
        "docker.io" | "index.docker.io" => "registry-1.docker.io".to_string(),
        _ => registry,
    };
    Reference {
        registry,
        repository,
        tag,
    }
}

/// Parse a `WWW-Authenticate: Bearer realm="..",service="..",scope=".."` header.
pub fn parse_bearer_challenge(h: &str) -> Option<(String, Vec<(String, String)>)> {
    let rest = h.trim().strip_prefix("Bearer ")?;
    let mut params = Vec::new();
    for kv in split_top_commas(rest) {
        if let Some((k, v)) = kv.split_once('=') {
            params.push((k.trim().to_string(), v.trim().trim_matches('"').to_string()));
        }
    }
    let realm = params.iter().find(|(k, _)| k == "realm")?.1.clone();
    Some((realm, params))
}

/// Split on commas that are not inside double quotes.
fn split_top_commas(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    for c in s.chars() {
        match c {
            '"' => {
                in_q = !in_q;
                cur.push(c);
            }
            ',' if !in_q => {
                out.push(std::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub struct Client {
    agent: ureq::Agent,
    base: String,     // <scheme>://<registry>
    registry: String, // host[:port] this client talks to
    repo: String,
    creds: Option<(String, String)>,
    token: Option<String>,
    /// Whether this client's own registry is plain HTTP.
    plaintext: bool,
}

/// The bare host of a `host[:port]` authority or a full URL — no scheme, port, or path.
/// Used for EXACT host comparison so a look-alike name (`localhost.attacker.com`) can't
/// pass a loopback/same-host check by prefix. Handles bracketed (`[::1]:5000`) and bare
/// (`::1`) IPv6 as well as `host:port`.
fn host_of(s: &str) -> &str {
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let s = s.split('/').next().unwrap_or(s); // drop any path
                                              // Bracketed IPv6: `[host]` or `[host]:port` ONLY. Reject trailing junk after `]`
                                              // (e.g. `[::1]evil.com`), else a look-alike would resolve to the inner host and
                                              // masquerade as loopback. On anything malformed return `s` (won't match loopback).
    if let Some(rest) = s.strip_prefix('[') {
        return match rest.split_once(']') {
            Some((host, after))
                if after.is_empty()
                    || (after.starts_with(':')
                        && after[1..].bytes().all(|b| b.is_ascii_digit())) =>
            {
                host
            }
            _ => s,
        };
    }
    match s.rsplit_once(':') {
        // Strip a trailing `:port` (all-digits) — but only when the remaining host has no
        // other colon, so a bare IPv6 like `::1` (multiple colons, no port) stays intact.
        Some((h, p))
            if !h.is_empty() && !h.contains(':') && p.bytes().all(|b| b.is_ascii_digit()) =>
        {
            h
        }
        _ => s,
    }
}

fn is_loopback_host(h: &str) -> bool {
    h == "localhost" || h == "127.0.0.1" || h == "::1"
}

/// Plain HTTP for loopback, or a registry marked `insecure` in the config; HTTPS otherwise.
fn is_plaintext_registry(registry: &str) -> bool {
    is_loopback_host(host_of(registry)) || crate::config::is_insecure(registry)
}

impl Client {
    pub fn new(reference: &Reference, creds: Option<(String, String)>) -> Self {
        // From config, not a parameter, so every caller (CLI or embedder) behaves the same.
        let plaintext = is_plaintext_registry(&reference.registry);
        let scheme = if plaintext { "http" } else { "https" };
        Client {
            // Per-phase, not a whole-call deadline: a multi-GB layer streams for minutes and
            // an overall timeout kills it mid-download however healthy the transfer is.
            agent: ureq::AgentBuilder::new()
                .timeout_connect(std::time::Duration::from_secs(10))
                .timeout_read(std::time::Duration::from_secs(60))
                .timeout_write(std::time::Duration::from_secs(60))
                .build(),
            base: format!("{scheme}://{}", reference.registry),
            registry: reference.registry.clone(),
            repo: reference.repository.clone(),
            creds,
            token: None,
            plaintext,
        }
    }

    /// Probe /v2/ and, if challenged, fetch a Bearer token for `scope`.
    pub fn authenticate(&mut self, scope: &str) -> Result<()> {
        let url = format!("{}/v2/", self.base);
        match self.agent.get(&url).call() {
            Ok(_) => Ok(()), // open registry, no auth needed
            Err(ureq::Error::Status(401, resp)) => {
                let challenge = resp
                    .header("WWW-Authenticate")
                    .context("401 without WWW-Authenticate")?
                    .to_string();
                let (realm, params) =
                    parse_bearer_challenge(&challenge).context("unparseable Bearer challenge")?;
                // The realm is attacker-influenced — it comes straight from the registry's
                // own challenge header — and we may attach Basic credentials to the token
                // request below. Require a TLS realm (or an explicit localhost dev registry)
                // so a hostile/MITM'd registry can't set `realm` to an http:// URL of its
                // choosing and harvest the credentials in cleartext.
                if self.creds.is_some() && !realm_is_safe(&realm, &self.registry, self.plaintext) {
                    bail!(
                        "refusing to send registry credentials to a non-HTTPS auth realm {realm:?}"
                    );
                }
                let get = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
                let mut req = self.agent.get(&realm);
                if let Some(svc) = get("service") {
                    req = req.query("service", &svc);
                }
                req = req.query("scope", scope);
                if let Some((u, p)) = &self.creds {
                    let b = base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        format!("{u}:{p}"),
                    );
                    req = req.set("Authorization", &format!("Basic {b}"));
                }
                let tok: serde_json::Value = req.call().context("token request")?.into_json()?;
                let t = tok["token"]
                    .as_str()
                    .or_else(|| tok["access_token"].as_str())
                    .context("token response had no token")?;
                self.token = Some(t.to_string());
                Ok(())
            }
            Err(e) => bail!("registry /v2/ probe failed: {e}"),
        }
    }

    fn auth_header(&self, req: ureq::Request) -> ureq::Request {
        match &self.token {
            Some(t) => req.set("Authorization", &format!("Bearer {t}")),
            None => req,
        }
    }

    /// GET a manifest (by tag or digest); returns (bytes, content-type).
    ///
    /// When `reference` is a digest (`sha256:…`), the returned bytes are verified to hash to
    /// it — a digest-pinned pull is a content-integrity promise, so a registry/MITM serving a
    /// *different* manifest for that digest is rejected rather than trusted. Tag pulls have no
    /// such promise (the tag is whatever the registry says today) and are not checked here.
    pub fn get_manifest(&self, reference: &str) -> Result<(Vec<u8>, String)> {
        let url = format!("{}/v2/{}/manifests/{}", self.base, self.repo, reference);
        let resp = self
            .auth_header(self.agent.get(&url))
            .set("Accept", ACCEPT_MANIFESTS)
            .call()
            .with_context(|| format!("GET manifest {reference}"))?;
        let ct = resp.header("Content-Type").unwrap_or("").to_string();
        let body = read_body(resp, MAX_MANIFEST_BYTES)?;
        verify_digest(reference, &body).context("manifest digest verification")?;
        Ok((body, ct))
    }

    /// GET a blob by its content digest, verifying the bytes hash to that digest — a
    /// tampered blob from a hostile/MITM'd registry is rejected at fetch, not merely caught
    /// later at unpack.
    pub fn get_blob(&self, digest: &str) -> Result<Vec<u8>> {
        let url = format!("{}/v2/{}/blobs/{}", self.base, self.repo, digest);
        let resp = self
            .auth_header(self.agent.get(&url))
            .call()
            .with_context(|| format!("GET blob {digest}"))?;
        let body = read_body(resp, MAX_BLOB_BYTES)?;
        verify_digest(digest, &body).context("blob digest verification")?;
        Ok(body)
    }

    pub fn blob_exists(&self, digest: &str) -> bool {
        let url = format!("{}/v2/{}/blobs/{}", self.base, self.repo, digest);
        self.auth_header(self.agent.head(&url)).call().is_ok()
    }

    /// Chunked blob upload: POST a session, PATCH fixed-size chunks streamed from
    /// the file (so multi-GB layers never sit fully in memory), then PUT to close
    /// with the digest. Skips the upload if the registry already has the blob.
    pub fn push_blob_file(&self, digest: &str, path: &std::path::Path) -> Result<()> {
        if self.blob_exists(digest) {
            return Ok(());
        }
        let start = format!("{}/v2/{}/blobs/uploads/", self.base, self.repo);
        let resp = self
            .auth_header(self.agent.post(&start))
            .set("Content-Length", "0")
            .call()
            .context("start blob upload")?;
        let mut location = absolutize(
            &self.base,
            resp.header("Location")
                .context("upload start had no Location")?,
        );

        let mut file = std::fs::File::open(path).with_context(|| format!("open {path:?}"))?;
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut offset: u64 = 0;
        loop {
            let n = read_full(&mut file, &mut buf)?;
            if n == 0 {
                break;
            }
            let end = offset + n as u64 - 1;
            let resp = self
                .auth_header(self.agent.request("PATCH", &location))
                .set("Content-Type", "application/octet-stream")
                .set("Content-Range", &format!("{offset}-{end}"))
                .send_bytes(&buf[..n])
                .with_context(|| format!("PATCH chunk at offset {offset}"))?;
            // Each PATCH returns the next upload location to use.
            location = match resp.header("Location") {
                Some(l) => absolutize(&self.base, l),
                None => location,
            };
            offset += n as u64;
        }

        let put_url = if location.contains('?') {
            format!("{location}&digest={digest}")
        } else {
            format!("{location}?digest={digest}")
        };
        self.auth_header(self.agent.put(&put_url))
            .send_bytes(&[])
            .context("PUT finalize blob")?;
        Ok(())
    }

    pub fn put_manifest(&self, reference: &str, media_type: &str, data: &[u8]) -> Result<()> {
        let url = format!("{}/v2/{}/manifests/{}", self.base, self.repo, reference);
        self.auth_header(self.agent.put(&url))
            .set("Content-Type", media_type)
            .send_bytes(data)
            .context("PUT manifest")?;
        Ok(())
    }
}

/// Blobs are read fully into memory, so a registry that streams without end (hostile, MITM,
/// or just broken) could drive us to OOM. Cap the read: layers legitimately reach hundreds of
/// MB, so the ceiling is generous — it bounds the pathological case, it doesn't police image
/// size.
const MAX_BLOB_BYTES: u64 = 8 * 1024 * 1024 * 1024; // 8 GiB
/// Manifests and configs are small JSON documents; a tight cap catches a flood on the
/// manifest endpoint with no risk to real images.
const MAX_MANIFEST_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB

/// Read a response body into memory, refusing to buffer more than `max` bytes.
fn read_body(resp: ureq::Response, max: u64) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    // Read one past the cap so "exactly at the cap" is distinguishable from "over".
    resp.into_reader().take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        bail!("response body exceeds the {max}-byte cap; refusing to buffer further");
    }
    Ok(buf)
}

/// Whether an auth realm is safe for Basic credentials: TLS, loopback, or a plaintext realm
/// on this same registry when it's marked insecure. Blocks a hostile registry from steering
/// credentials to a plaintext host of its choosing.
fn realm_is_safe(realm: &str, registry: &str, plaintext: bool) -> bool {
    if realm.starts_with("https://") {
        return true;
    }
    if !realm.starts_with("http://") {
        return false; // unknown scheme — refuse to send credentials
    }
    // Exact host match, never a prefix: `http://localhost.attacker.com/...` is NOT
    // loopback, and a hostile registry can't steer creds to a look-alike of itself.
    let rh = host_of(realm);
    is_loopback_host(rh) || (plaintext && rh == host_of(registry))
}

/// If `reference` is a `sha256:` digest, verify `data` hashes to it. A tag reference (no
/// `sha256:` prefix) carries no integrity promise and passes through unchecked.
fn verify_digest(reference: &str, data: &[u8]) -> Result<()> {
    if let Some(hex) = reference.strip_prefix("sha256:") {
        let actual = crate::image::sha256_hex(data);
        if !actual.eq_ignore_ascii_case(hex) {
            bail!("digest mismatch: expected {reference}, got sha256:{actual}");
        }
    }
    Ok(())
}

/// Registry upload Locations may be absolute URLs or registry-relative paths.
fn absolutize(base: &str, loc: &str) -> String {
    if loc.starts_with("http://") || loc.starts_with("https://") {
        loc.to_string()
    } else {
        format!("{base}{loc}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_parsing() {
        assert_eq!(
            parse_reference("ghcr.io/acme/img:v1"),
            Reference {
                registry: "ghcr.io".into(),
                repository: "acme/img".into(),
                tag: "v1".into()
            }
        );
        assert_eq!(
            parse_reference("alpine"),
            Reference {
                registry: "registry-1.docker.io".into(),
                repository: "library/alpine".into(),
                tag: "latest".into()
            }
        );
        assert_eq!(
            parse_reference("user/img"),
            Reference {
                registry: "registry-1.docker.io".into(),
                repository: "user/img".into(),
                tag: "latest".into()
            }
        );
        assert_eq!(
            parse_reference("localhost:5000/x:1").registry,
            "localhost:5000"
        );
    }

    #[test]
    fn bearer_challenge_parsing() {
        let h = r#"Bearer realm="https://auth.example.io/token",service="registry.example.io",scope="repository:library/alpine:pull""#;
        let (realm, params) = parse_bearer_challenge(h).unwrap();
        assert_eq!(realm, "https://auth.example.io/token");
        assert!(params
            .iter()
            .any(|(k, v)| k == "service" && v == "registry.example.io"));
        assert!(params
            .iter()
            .any(|(k, v)| k == "scope" && v == "repository:library/alpine:pull"));
        assert!(parse_bearer_challenge("Basic realm=x").is_none());
    }

    #[test]
    fn helpers() {
        assert_eq!(
            split_top_commas(r#"a="x,y",b="z""#),
            vec![r#"a="x,y""#.to_string(), r#"b="z""#.to_string()]
        );
        assert_eq!(absolutize("https://r", "/v2/up"), "https://r/v2/up");
        assert_eq!(
            absolutize("https://r", "https://other/up"),
            "https://other/up"
        );
        let mut buf = [0u8; 4];
        let n = read_full(&mut &b"abcdefg"[..], &mut buf).unwrap();
        assert_eq!(n, 4);
        assert_eq!(&buf, b"abcd");
    }

    #[test]
    fn verify_digest_matches_rejects_and_passes_tags() {
        let data = b"hello world";
        let good = format!("sha256:{}", crate::image::sha256_hex(data));
        assert!(
            verify_digest(&good, data).is_ok(),
            "matching digest verifies"
        );
        // Case-insensitive hex.
        assert!(verify_digest(&good.to_uppercase(), data).is_ok());
        // A digest that does not match the bytes is refused — the integrity guarantee.
        assert!(
            verify_digest("sha256:deadbeef", data).is_err(),
            "a wrong digest must be rejected"
        );
        // A tag reference (no sha256: prefix) carries no promise and passes through.
        assert!(verify_digest("latest", data).is_ok());
        assert!(verify_digest("v1.2.3", data).is_ok());
    }

    #[test]
    fn realm_is_safe_requires_tls_or_loopback() {
        let reg = "registry.example.io";
        assert!(realm_is_safe("https://auth.example.io/token", reg, false));
        assert!(realm_is_safe("http://localhost:5000/token", reg, false));
        assert!(realm_is_safe("http://127.0.0.1/token", reg, false));
        // The attack this blocks: a challenge steering Basic creds to a plaintext host.
        assert!(!realm_is_safe("http://evil.example.io/token", reg, false));
        assert!(!realm_is_safe("http://10.0.0.5/token", reg, false));
        // Look-alike hosts must NOT pass as loopback by prefix match.
        assert!(!realm_is_safe(
            "http://localhost.attacker.com/token",
            reg,
            false
        ));
        assert!(!realm_is_safe(
            "http://127.0.0.1.attacker.com/token",
            reg,
            false
        ));
        // Same-host allowance is exact, not a prefix of the registry authority.
        assert!(!realm_is_safe(
            "http://registry.internal:5000.evil.com/token",
            "registry.internal:5000",
            true
        ));
    }

    #[test]
    fn plaintext_registry_only_trusts_a_realm_on_itself() {
        // Its own plaintext realm is allowed.
        assert!(realm_is_safe(
            "http://registry.internal:5000/token",
            "registry.internal:5000",
            true
        ));
        // But not a different host, even if that one is also marked insecure.
        assert!(!realm_is_safe(
            "http://other.internal:5000/token",
            "registry.internal:5000",
            true
        ));
        // TLS-required registry: its own http realm is still refused.
        assert!(!realm_is_safe(
            "http://registry.internal:5000/token",
            "registry.internal:5000",
            false
        ));
    }

    #[test]
    fn loopback_is_plaintext_without_any_config() {
        assert!(is_plaintext_registry("127.0.0.1:15001"));
        assert!(is_plaintext_registry("localhost:5000"));
        // A look-alike host is NOT loopback (prefix match would wrongly downgrade to HTTP).
        assert!(!is_plaintext_registry("localhost.attacker.com:5000"));
        assert!(!is_plaintext_registry("127.0.0.1.attacker.com"));
        // IPv6 loopback, bare and bracketed, with and without a port.
        assert!(is_plaintext_registry("::1"));
        assert!(is_plaintext_registry("[::1]:5000"));
        assert_eq!(host_of("[::1]:5000"), "::1");
        assert_eq!(host_of("::1"), "::1");
        assert_eq!(host_of("http://[::1]:5000/token"), "::1");
        assert_eq!(host_of("registry.internal:5000"), "registry.internal");
        // Trailing junk after `]` must NOT resolve to the inner host (loopback spoof).
        assert!(!is_plaintext_registry("[::1]evil.attacker.com"));
        assert_ne!(host_of("http://[::1]evil.attacker.com/token"), "::1");
        assert!(!realm_is_safe(
            "http://[::1]evil.attacker.com/token",
            "reg.example.io",
            false
        ));
    }
}
