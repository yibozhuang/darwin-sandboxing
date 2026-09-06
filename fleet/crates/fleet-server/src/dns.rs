// SPDX-License-Identifier: MIT

//! Cluster DNS — a tiny UDP DNS server that answers A queries for `<service>.fleet`
//! (or `<service>.<namespace>.fleet`) with the service's live endpoint IPs. This is
//! the *live* half of service discovery: unlike the agent's start-time env injection,
//! names resolve to current endpoints on every lookup. Point a macOS scoped resolver
//! (`/etc/resolver/fleet` -> this server) at it and sandboxes reach peers by name.
//!
//! Pure Rust: DNS wire format parsed/serialized by hand, no DNS crate.

use fleet_api::Store;
use std::net::Ipv4Addr;
use std::sync::Arc;
use tokio::net::UdpSocket;

/// Serve cluster DNS on `addr` (e.g. `127.0.0.1:15353`) until the process exits.
pub async fn serve(store: Arc<dyn Store>, addr: &str) -> anyhow::Result<()> {
    let sock = UdpSocket::bind(addr).await?;
    tracing::info!(%addr, "cluster DNS listening (*.fleet)");
    let mut buf = [0u8; 512];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
            continue;
        };
        if let Some(resp) = handle(&buf[..n], &store).await {
            let _ = sock.send_to(&resp, peer).await;
        }
    }
}

/// Read a (non-compressed) DNS name starting at `pos`; returns (name, next-pos).
fn read_name(buf: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    loop {
        let len = *buf.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        let label = buf.get(pos..pos + len)?;
        labels.push(String::from_utf8_lossy(label).to_string());
        pos += len;
    }
    Some((labels.join("."), pos))
}

/// Resolve `<svc>.fleet` / `<svc>.<ns>.fleet` to the service's endpoint IPv4s.
async fn resolve(name: &str, store: &Arc<dyn Store>) -> Vec<Ipv4Addr> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let Some(rest) = name.strip_suffix(".fleet") else {
        return vec![];
    };
    let parts: Vec<&str> = rest.split('.').collect();
    let (svc, ns) = match parts.as_slice() {
        [s] => (*s, "default"),
        [s, n] => (*s, *n),
        _ => return vec![],
    };
    let Ok(obj) = store.get("Service", ns, svc).await else {
        return vec![];
    };
    let mut ips: Vec<Ipv4Addr> = obj
        .status
        .get("endpoints")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|e| e.get("address").and_then(|x| x.as_str()))
                .filter_map(|addr| addr.split(':').next())
                .filter_map(|h| h.parse::<Ipv4Addr>().ok())
                .collect()
        })
        .unwrap_or_default();
    ips.sort();
    ips.dedup();
    ips
}

async fn handle(q: &[u8], store: &Arc<dyn Store>) -> Option<Vec<u8>> {
    if q.len() < 12 || u16::from_be_bytes([q[4], q[5]]) < 1 {
        return None;
    }
    let (name, end) = read_name(q, 12)?;
    // The question is NAME + QTYPE(2) + QCLASS(2). Require all four trailing bytes before
    // reading qtype or echoing the question back: a packet truncated mid-QTYPE/QCLASS would
    // otherwise panic the `q[12..end + 4]` slice below — a remote DoS on this unauthenticated
    // UDP listener from a single crafted datagram.
    if end + 4 > q.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([q[end], q[end + 1]]);
    let ips = if qtype == 1 {
        resolve(&name, store).await
    } else {
        vec![]
    };

    let mut r = Vec::with_capacity(64);
    r.extend_from_slice(&q[0..2]); // ID
    r.push(0x84 | (q[2] & 0x01)); // QR=1, AA=1, RD copied
    r.push(0x00); // RA=0, RCODE=0
    r.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    r.extend_from_slice(&(ips.len() as u16).to_be_bytes()); // ANCOUNT
    r.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT, ARCOUNT
    r.extend_from_slice(&q[12..end + 4]); // echo the question
    for ip in ips {
        r.extend_from_slice(&[0xC0, 0x0C]); // NAME -> pointer to question
        r.extend_from_slice(&[0, 1, 0, 1]); // TYPE A, CLASS IN
        r.extend_from_slice(&30u32.to_be_bytes()); // TTL
        r.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        r.extend_from_slice(&ip.octets());
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_api::{MemoryStore, Object};

    #[tokio::test]
    async fn resolves_service_endpoints_to_a_records() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let mut svc = Object::new("Service", "web");
        svc.status = serde_json::json!({ "endpoints": [
            { "replica": "web-0", "address": "10.0.0.1:8080" },
            { "replica": "web-1", "address": "10.0.0.2:8080" },
        ]});
        store.create(svc).await.unwrap();

        assert_eq!(
            resolve("web.fleet", &store).await,
            vec![
                "10.0.0.1".parse::<Ipv4Addr>().unwrap(),
                "10.0.0.2".parse().unwrap()
            ]
        );
        assert_eq!(resolve("web.default.fleet", &store).await.len(), 2);
        assert!(resolve("nope.fleet", &store).await.is_empty());
        assert!(resolve("web.example.com", &store).await.is_empty());
    }

    #[tokio::test]
    async fn builds_a_valid_dns_response() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let mut svc = Object::new("Service", "web");
        svc.status =
            serde_json::json!({ "endpoints": [{ "replica": "web-0", "address": "10.0.0.5:80" }]});
        store.create(svc).await.unwrap();
        // query for "web.fleet" A
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["web", "fleet"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&[0, 1, 0, 1]); // QTYPE A, QCLASS IN
        let r = handle(&q, &store).await.unwrap();
        assert_eq!(&r[0..2], &[0x12, 0x34]); // echoed ID
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1); // ANCOUNT
        assert_eq!(&r[r.len() - 4..], &[10, 0, 0, 5]); // A record RDATA
    }

    #[tokio::test]
    async fn truncated_questions_return_none_not_panic() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        // A well-formed name terminator but the 4-byte QTYPE/QCLASS cut short at every
        // boundary. Each must be handled gracefully (None), never panic the slice.
        let base = {
            let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            for label in ["web", "fleet"] {
                q.push(label.len() as u8);
                q.extend_from_slice(label.as_bytes());
            }
            q.push(0); // name terminator; `end` points just past this
            q
        };
        // 0..=3 trailing bytes present: all short of the required 4, so all -> None.
        for extra in 0..4 {
            let mut q = base.clone();
            q.extend_from_slice(&[1u8; 4][..extra]);
            assert!(
                handle(&q, &store).await.is_none(),
                "a question with {extra} trailing bytes must be rejected, not panic"
            );
        }
        // A header-only / empty datagram must also be safe.
        assert!(handle(&[], &store).await.is_none());
        assert!(handle(&base[..12], &store).await.is_none());
    }
}
