// SPDX-License-Identifier: MIT

//! A tiny, dependency-free OCI **Distribution v2** registry — enough to `keg push`
//! to and `keg pull`/fleet-pull from. std-only, so it builds with a single `rustc`
//! and runs as a self-contained binary inside a keg image / fleet App.
//!
//! Storage is on disk under $REGISTRY_ROOT (default ./data, or a fleet volume):
//!   data/blobs/<digest>          content-addressed layers + configs
//!   data/manifests/<repo>/<ref>  image manifests
//!   data/uploads/<id>            in-flight chunked uploads
//!
//! Not production-grade (no auth, no GC, no range validation) — a working local
//! registry for the examples and dev.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static UPLOAD_SEQ: AtomicU64 = AtomicU64::new(0);

fn root() -> PathBuf {
    PathBuf::from(std::env::var("REGISTRY_ROOT").unwrap_or_else(|_| "data".into()))
}

/// Map a digest ("sha256:abc…") to a flat filename.
fn safe(name: &str) -> String {
    name.replace(['/', ':'], "_")
}

fn main() {
    let addr = format!("0.0.0.0:{}", std::env::var("PORT").unwrap_or_else(|_| "5000".into()));
    for d in ["blobs", "manifests", "uploads"] {
        let _ = std::fs::create_dir_all(root().join(d));
    }
    let listener = match TcpListener::bind(&addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind {addr} failed: {e}");
            std::process::exit(1);
        }
    };
    eprintln!("keg-registry listening on {addr}, root={}", root().display());
    for stream in listener.incoming().flatten() {
        std::thread::spawn(move || {
            if let Err(e) = handle(stream) {
                eprintln!("request error: {e}");
            }
        });
    }
}

fn handle(mut stream: TcpStream) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let (method, target) = (parts[0].to_string(), parts[1].to_string());
    // headers
    let mut clen = 0usize;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h)? == 0 {
            break;
        }
        let t = h.trim();
        if t.is_empty() {
            break;
        }
        if let Some(v) = t.to_ascii_lowercase().strip_prefix("content-length:") {
            clen = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; clen];
    if clen > 0 {
        reader.read_exact(&mut body)?;
    }
    // Blob GETs stream from disk: a layer can be many GB, and reading it into a Vec (then
    // copying it into the response) would need twice its size in RAM per request.
    if method == "GET" {
        if let Some(path) = blob_path(&target) {
            return match std::fs::File::open(&path).and_then(|f| {
                let len = f.metadata()?.len();
                Ok((f, len))
            }) {
                Ok((mut f, len)) => {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {len}\r\n\r\n"
                    );
                    stream.write_all(head.as_bytes())?;
                    std::io::copy(&mut f, &mut stream).map(|_| ())
                }
                // A read error must NOT look like a successful empty body.
                Err(e) => {
                    eprintln!("blob open failed: {e}");
                    stream.write_all(&resp("500 Internal Server Error", &[], b""))
                }
            };
        }
    }
    let resp = route(&method, &target, &body);
    stream.write_all(&resp)
}

/// On-disk path for a `/v2/<repo>/blobs/<digest>` target, if that is what this is.
fn blob_path(target: &str) -> Option<std::path::PathBuf> {
    let path = target.split_once('?').map(|(p, _)| p).unwrap_or(target);
    let rest = path.strip_prefix("/v2/")?;
    let i = rest.find("/blobs/")?;
    let digest = &rest[i + "/blobs/".len()..];
    if digest.is_empty() || digest.contains('/') {
        return None; // an upload session (/blobs/uploads/...), not a blob fetch
    }
    let p = root().join("blobs").join(safe(digest));
    p.exists().then_some(p)
}

fn resp(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    // One request per connection, so say so: HTTP/1.1 assumes keep-alive otherwise, and a
    // client that pools the socket hits EOF on its next request.
    let mut r = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        r.push_str(&format!("{k}: {v}\r\n"));
    }
    r.push_str("\r\n");
    let mut out = r.into_bytes();
    out.extend_from_slice(body);
    out
}

fn route(method: &str, target: &str, body: &[u8]) -> Vec<u8> {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    // API version check
    if method == "GET" && path == "/v2/" {
        return resp("200 OK", &[], b"{}");
    }
    let Some(rest) = path.strip_prefix("/v2/") else {
        return resp("404 Not Found", &[], b"");
    };

    // --- blob upload: POST starts a session, PATCH appends, PUT finalizes ---
    if method == "POST" && rest.ends_with("/blobs/uploads/") {
        let repo = rest.trim_end_matches("/blobs/uploads/");
        let id = UPLOAD_SEQ.fetch_add(1, Ordering::SeqCst);
        let uid = format!("{}-{id}", std::process::id());
        let _ = std::fs::write(root().join("uploads").join(&uid), b"");
        let loc = format!("/v2/{repo}/blobs/uploads/{uid}");
        return resp("202 Accepted", &[("Location", &loc), ("Docker-Upload-UUID", &uid)], b"");
    }
    if let Some(uid) = rest.rsplit("/blobs/uploads/").next().filter(|_| rest.contains("/blobs/uploads/")) {
        let up = root().join("uploads").join(uid);
        if method == "PATCH" {
            append(&up, body);
            return resp("202 Accepted", &[("Location", path), ("Docker-Upload-UUID", uid)], b"");
        }
        if method == "PUT" {
            append(&up, body); // trailing bytes may ride along on the final PUT
            let digest = query.split('&').find_map(|kv| kv.strip_prefix("digest=")).unwrap_or("");
            if !digest.is_empty() {
                let _ = std::fs::rename(&up, root().join("blobs").join(safe(digest)));
            }
            let loc = format!("/v2/blobs/{digest}");
            return resp("201 Created", &[("Docker-Content-Digest", digest), ("Location", &loc)], b"");
        }
    }

    // --- blob download ---
    if let Some(i) = rest.find("/blobs/") {
        let digest = &rest[i + "/blobs/".len()..];
        let p = root().join("blobs").join(safe(digest));
        if !p.exists() {
            return resp("404 Not Found", &[], b"");
        }
        return match method {
            "HEAD" => resp("200 OK", &[("Docker-Content-Digest", digest)], b""),
            // Signal "stream this file" rather than buffering it — see handle().
            "GET" => Vec::new(),
            _ => resp("405 Method Not Allowed", &[], b""),
        };
    }

    // --- manifests ---
    if let Some(i) = rest.find("/manifests/") {
        let repo = &rest[..i];
        let reference = &rest[i + "/manifests/".len()..];
        let dir = root().join("manifests").join(safe(repo));
        let p = dir.join(safe(reference));
        if method == "PUT" {
            let _ = std::fs::create_dir_all(&dir);
            let _ = std::fs::write(&p, body);
            return resp("201 Created", &[("Location", path)], b"");
        }
        if (method == "GET" || method == "HEAD") && p.exists() {
            let ct = "application/vnd.oci.image.manifest.v1+json";
            let data = std::fs::read(&p).unwrap_or_default();
            let hdr = [("Content-Type", ct)];
            return if method == "HEAD" { resp("200 OK", &hdr, b"") } else { resp("200 OK", &hdr, &data) };
        }
        return resp("404 Not Found", &[], b"");
    }

    resp("404 Not Found", &[], b"")
}

fn append(path: &Path, data: &[u8]) {
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(data);
    }
}
