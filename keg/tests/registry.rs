// SPDX-License-Identifier: MIT

//! Round-trips the `keg` binary against an in-process mock OCI registry (plain
//! HTTP on localhost), exercising the Distribution v2 client + push/pull paths
//! that can't run against a real registry.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

const KEG: &str = env!("CARGO_BIN_EXE_keg");
static N: AtomicU32 = AtomicU32::new(0);
type Store = Arc<Mutex<HashMap<String, Vec<u8>>>>;

fn root(tag: &str) -> PathBuf {
    let n = N.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("keg-reg-{}-{}-{}", std::process::id(), tag, n));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn keg(root: &Path, args: &[&str]) -> Output {
    Command::new(KEG)
        .env("KEG_ROOT", root.join("store"))
        .args(args)
        .output()
        .expect("run keg")
}
fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string()
}

/// Minimal open (no-auth) OCI v2 registry over HTTP, storing blobs/manifests in memory.
fn start_mock() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let store: Store = Arc::new(Mutex::new(HashMap::new()));
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let st = store.clone();
            std::thread::spawn(move || handle(stream, st));
        }
    });
    format!("127.0.0.1:{}", addr.port())
}

fn http(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut r = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n", body.len());
    for (k, v) in headers {
        r.push_str(&format!("{k}: {v}\r\n"));
    }
    r.push_str("\r\n");
    let mut out = r.into_bytes();
    out.extend_from_slice(body);
    out
}

fn handle(mut stream: TcpStream, store: Store) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).is_err() || req_line.is_empty() {
        return;
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let (method, path) = (parts[0].to_string(), parts[1].to_string());
    let mut clen = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() {
            break;
        }
        let t = line.trim();
        if t.is_empty() {
            break;
        }
        if let Some(v) = t.to_lowercase().strip_prefix("content-length:") {
            clen = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; clen];
    if clen > 0 {
        let _ = reader.read_exact(&mut body);
    }
    let resp = route(&method, &path, &body, &store);
    let _ = stream.write_all(&resp);
}

fn route(method: &str, path: &str, body: &[u8], store: &Store) -> Vec<u8> {
    let (p, query) = path.split_once('?').unwrap_or((path, ""));
    if method == "GET" && p == "/v2/" {
        return http("200 OK", &[], b"{}");
    }
    let Some(rest) = p.strip_prefix("/v2/") else {
        return http("404 Not Found", &[], b"");
    };
    // blob upload session
    if method == "POST" && rest.ends_with("/blobs/uploads/") {
        return http("202 Accepted", &[("Location", p)], b"");
    }
    if rest.contains("/blobs/uploads/") {
        let key = format!("upload:{rest}");
        if method == "PATCH" {
            store
                .lock()
                .unwrap()
                .entry(key)
                .or_default()
                .extend_from_slice(body);
            return http("202 Accepted", &[("Location", p)], b"");
        }
        if method == "PUT" {
            let digest = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("digest="))
                .unwrap_or("");
            let mut data = store.lock().unwrap().remove(&key).unwrap_or_default();
            data.extend_from_slice(body);
            store.lock().unwrap().insert(format!("blob:{digest}"), data);
            return http("201 Created", &[], b"");
        }
    }
    if let Some(i) = rest.find("/blobs/") {
        let digest = &rest[i + 7..];
        let key = format!("blob:{digest}");
        let blob = store.lock().unwrap().get(&key).cloned();
        return match method {
            "HEAD" if blob.is_some() => http("200 OK", &[], b""),
            "GET" if blob.is_some() => http("200 OK", &[], &blob.unwrap()),
            _ => http("404 Not Found", &[], b""),
        };
    }
    if let Some(i) = rest.find("/manifests/") {
        let key = format!("manifest:{}:{}", &rest[..i], &rest[i + 11..]);
        if method == "PUT" {
            store.lock().unwrap().insert(key, body.to_vec());
            return http("201 Created", &[], b"");
        }
        if method == "GET" {
            if let Some(m) = store.lock().unwrap().get(&key).cloned() {
                let ct = "application/vnd.oci.image.manifest.v1+json";
                return http("200 OK", &[("Content-Type", ct)], &m);
            }
        }
        return http("404 Not Found", &[], b"");
    }
    http("404 Not Found", &[], b"")
}

#[test]
fn push_pull_roundtrip_against_mock() {
    let reg = start_mock();
    let r = root("rt");
    let f = r.join("Dsbxfile");
    std::fs::write(&f, "CMD [\"/bin/echo\",\"hi\"]\n").unwrap();
    assert!(
        keg(&r, &["build", "-f", f.to_str().unwrap(), "-t", "demo:1"])
            .status
            .success()
    );

    let target = format!("{reg}/myrepo:1");
    let push = keg(&r, &["push", "demo:1", &target]);
    assert!(
        push.status.success(),
        "push: {}",
        String::from_utf8_lossy(&push.stderr)
    );

    // pull into a fresh store and confirm it lands
    let r2 = root("rt2");
    let pull = keg(&r2, &["pull", &target]);
    assert!(
        pull.status.success(),
        "pull: {}",
        String::from_utf8_lossy(&pull.stderr)
    );
    assert!(out(&keg(&r2, &["images"])).contains(&target));

    // and the pulled image is runnable-shaped (inspect shows its policy)
    assert!(out(&keg(&r2, &["inspect", &target])).contains("command = \"/bin/echo\""));
}
