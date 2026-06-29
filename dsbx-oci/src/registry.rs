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

#[derive(Debug, PartialEq)]
pub struct Reference {
    pub registry: String,
    pub repository: String,
    pub tag: String,
}

/// Parse `host/repo:tag`, with Docker shorthand (`alpine` → docker.io/library/alpine).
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
    base: String, // https://<registry>
    repo: String,
    creds: Option<(String, String)>,
    token: Option<String>,
}

impl Client {
    pub fn new(reference: &Reference, creds: Option<(String, String)>) -> Self {
        Client {
            agent: ureq::AgentBuilder::new()
                .timeout(std::time::Duration::from_secs(60))
                .build(),
            base: format!("https://{}", reference.registry),
            repo: reference.repository.clone(),
            creds,
            token: None,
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
    pub fn get_manifest(&self, reference: &str) -> Result<(Vec<u8>, String)> {
        let url = format!("{}/v2/{}/manifests/{}", self.base, self.repo, reference);
        let resp = self
            .auth_header(self.agent.get(&url))
            .set("Accept", ACCEPT_MANIFESTS)
            .call()
            .with_context(|| format!("GET manifest {reference}"))?;
        let ct = resp.header("Content-Type").unwrap_or("").to_string();
        Ok((read_body(resp)?, ct))
    }

    pub fn get_blob(&self, digest: &str) -> Result<Vec<u8>> {
        let url = format!("{}/v2/{}/blobs/{}", self.base, self.repo, digest);
        let resp = self
            .auth_header(self.agent.get(&url))
            .call()
            .with_context(|| format!("GET blob {digest}"))?;
        read_body(resp)
    }

    pub fn blob_exists(&self, digest: &str) -> bool {
        let url = format!("{}/v2/{}/blobs/{}", self.base, self.repo, digest);
        self.auth_header(self.agent.head(&url)).call().is_ok()
    }

    /// Monolithic blob upload: POST to get a session, then PUT the data + digest.
    pub fn push_blob(&self, digest: &str, data: &[u8]) -> Result<()> {
        if self.blob_exists(digest) {
            return Ok(());
        }
        let start = format!("{}/v2/{}/blobs/uploads/", self.base, self.repo);
        let resp = self
            .auth_header(self.agent.post(&start))
            .set("Content-Length", "0")
            .call()
            .context("start blob upload")?;
        let location = resp
            .header("Location")
            .context("upload start had no Location")?
            .to_string();
        let put_url = if location.contains('?') {
            format!("{location}&digest={digest}")
        } else {
            format!("{location}?digest={digest}")
        };
        let put_url = absolutize(&self.base, &put_url);
        self.auth_header(self.agent.put(&put_url))
            .set("Content-Type", "application/octet-stream")
            .send_bytes(data)
            .context("PUT blob")?;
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

fn read_body(resp: ureq::Response) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    resp.into_reader().read_to_end(&mut buf)?;
    Ok(buf)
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
        let h = r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull""#;
        let (realm, params) = parse_bearer_challenge(h).unwrap();
        assert_eq!(realm, "https://auth.docker.io/token");
        assert!(params
            .iter()
            .any(|(k, v)| k == "service" && v == "registry.docker.io"));
        assert!(params
            .iter()
            .any(|(k, v)| k == "scope" && v == "repository:library/alpine:pull"));
        assert!(parse_bearer_challenge("Basic realm=x").is_none());
    }
}
