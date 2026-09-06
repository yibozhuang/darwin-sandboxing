// SPDX-License-Identifier: MIT

//! Black-box fuzz regression for the hand-rolled DNS parser (`dns::read_name` + `dns::handle`).
//! Guards the remote-DoS class fixed earlier (a truncated question used to panic the UDP
//! listener): spawns the real `dns::serve`, blasts it with random + structured-malformed
//! datagrams, then proves the server task never panicked by getting a valid answer to a good
//! query afterward. Deterministic (fixed PRNG seed); ~0.4s.

use std::net::UdpSocket;
use std::sync::Arc;
use std::time::Duration;

use fleet_api::{MemoryStore, Object, Store};

/// Tiny deterministic PRNG so the run is reproducible and needs no `rand` dep.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn byte(&mut self) -> u8 {
        (self.next() & 0xff) as u8
    }
    fn range(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// A grab-bag of adversarial DNS-ish datagrams: fully random, truncated, giant label
/// lengths, compression-pointer bytes (0xC0..), missing terminators, huge qdcount, etc.
fn mutate(rng: &mut Rng) -> Vec<u8> {
    match rng.range(6) {
        // fully random, random length up to 600 (exceeds the 512 recv buffer on purpose)
        0 => {
            let len = rng.range(600);
            (0..len).map(|_| rng.byte()).collect()
        }
        // valid-ish header, then random "name" bytes with no terminator
        1 => {
            let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            let len = rng.range(400);
            q.extend((0..len).map(|_| rng.byte()));
            q
        }
        // header + a label whose length byte overruns the packet
        2 => {
            let mut q = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            q.push(rng.byte() | 0x40); // length 64..255, almost certainly past the end
            q.extend((0..rng.range(8)).map(|_| rng.byte()));
            q
        }
        // header + compression pointer bytes (0xC0 xx) where the parser expects a label
        3 => {
            let mut q = vec![0x00, 0x01, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            q.push(0xC0);
            q.push(rng.byte());
            q
        }
        // well-formed name, then a QTYPE/QCLASS truncated at a random boundary
        4 => {
            let mut q = vec![0x55, 0x66, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            for label in ["web", "fleet"] {
                q.push(label.len() as u8);
                q.extend_from_slice(label.as_bytes());
            }
            q.push(0);
            q.extend((0..rng.range(4)).map(|_| rng.byte())); // 0..3 trailing bytes
            q
        }
        // absurd qdcount / short packet
        _ => {
            let mut q = vec![0xFF, 0xFF, 0x01, 0x00, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0];
            q.truncate(rng.range(12).max(1));
            q
        }
    }
}

// Multi-thread: the test body does blocking std-UDP I/O, which on a current-thread runtime
// would starve the spawned `serve()` task and it could never process a datagram.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_parser_survives_malformed_datagrams() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let mut svc = Object::new("Service", "web");
    svc.status =
        serde_json::json!({ "endpoints": [{ "replica": "web-0", "address": "10.0.0.5:80" }]});
    store.create(svc).await.unwrap();

    // Discover a free UDP port (bind :0, read it, drop), then hand it to serve(). Small
    // TOCTOU window; retry across a few ports and confirm with a pre-barrage good query.
    fn good_query() -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["web", "fleet"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&[0, 1, 0, 1]); // QTYPE A, QCLASS IN
        q
    }
    fn answers(server_addr: &str) -> bool {
        let c = match UdpSocket::bind("127.0.0.1:0") {
            Ok(c) => c,
            Err(_) => return false,
        };
        c.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        if c.connect(server_addr).is_err() {
            return false;
        }
        for _ in 0..10 {
            let _ = c.send(&good_query());
            let mut buf = [0u8; 1500];
            if let Ok(n) = c.recv(&mut buf) {
                if n >= 8 && u16::from_be_bytes([buf[6], buf[7]]) == 1 {
                    return true;
                }
            }
        }
        false
    }

    let mut server_addr = String::new();
    for _ in 0..12 {
        let port = {
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            s.local_addr().unwrap().port()
        };
        let cand = format!("127.0.0.1:{port}");
        let srv_store = store.clone();
        let saddr = cand.clone();
        tokio::spawn(async move {
            let _ = fleet_server::dns::serve(srv_store, &saddr).await;
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        if answers(&cand) {
            server_addr = cand;
            break;
        }
    }
    assert!(
        !server_addr.is_empty(),
        "HARNESS: could not stand up the DNS server on any port"
    );

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    // Non-blocking so malformed packets (which the server drops -> no reply) don't cost a
    // read-timeout each; we only drain replies opportunistically.
    client.set_nonblocking(true).unwrap();
    client.connect(&server_addr).unwrap();

    let mut rng = Rng(0x9E3779B97F4A7C15);
    let iters = 50_000;
    let mut buf = [0u8; 1500];
    for _ in 0..iters {
        let pkt = mutate(&mut rng);
        let _ = client.send(&pkt);
        // Opportunistically drain (WouldBlock is fine); don't assert on content.
        let _ = client.recv(&mut buf);
    }
    client
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    client.set_nonblocking(false).unwrap();

    // The liveness check: after the barrage, a well-formed query must still be answered,
    // which is only possible if the serve task never panicked out of its loop.
    let mut good = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["web", "fleet"] {
        good.push(label.len() as u8);
        good.extend_from_slice(label.as_bytes());
    }
    good.push(0);
    good.extend_from_slice(&[0, 1, 0, 1]); // QTYPE A, QCLASS IN

    // Retry a few times to absorb UDP loss under load.
    let mut answered = false;
    for _ in 0..20 {
        let _ = client.send(&good);
        let mut buf = [0u8; 1500];
        if let Ok(n) = client.recv(&mut buf) {
            // ANCOUNT at bytes 6..8 should be 1 (the web-0 A record).
            if n >= 8 && u16::from_be_bytes([buf[6], buf[7]]) == 1 {
                answered = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        answered,
        "DNS server stopped answering after {iters} malformed datagrams — parser likely panicked"
    );
}
