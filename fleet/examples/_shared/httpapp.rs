// SPDX-License-Identifier: MIT

//! A tiny, dependency-free HTTP app shared by the web / health examples. std-only, so
//! it builds with a single `rustc` and runs self-contained in a keg image.
//!
//!   GET /healthz  -> 200 "ok"          (readiness/liveness probe target)
//!   GET <any>     -> 200 with a line identifying this replica + the path
//!
//! Config via env: PORT (default 8080), MESSAGE (default "hello from fleet"),
//! REPLICA (shown in the response; the agent sets FLEET_REPLICA per replica).

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};

fn main() {
    let port = std::env::var("PORT").unwrap_or_else(|_| "8080".into());
    let msg = std::env::var("MESSAGE").unwrap_or_else(|_| "hello from fleet".into());
    let replica = std::env::var("REPLICA")
        .or_else(|_| std::env::var("FLEET_REPLICA"))
        .unwrap_or_else(|_| "?".into());
    let addr = format!("0.0.0.0:{port}");
    let listener = match TcpListener::bind(&addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind {addr} failed: {e}");
            std::process::exit(1);
        }
    };
    eprintln!("httpapp listening on {addr} (replica {replica})");
    for stream in listener.incoming().flatten() {
        let (msg, replica) = (msg.clone(), replica.clone());
        std::thread::spawn(move || handle(stream, &msg, &replica));
    }
}

fn handle(mut stream: TcpStream, msg: &str, replica: &str) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
    // drain headers
    loop {
        let mut h = String::new();
        match reader.read_line(&mut h) {
            Ok(0) => break,
            Ok(_) if h.trim().is_empty() => break,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    eprintln!("{replica}: GET {path}");
    let body = if path == "/healthz" {
        "ok\n".to_string()
    } else {
        format!("{msg}\nreplica: {replica}\npath: {path}\n")
    };
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}
