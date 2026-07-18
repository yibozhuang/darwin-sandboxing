//! Replica health (readiness + liveness). The agent probes each replica that declares
//! a `health` check against its own overlay IP: a TCP connect is the readiness signal,
//! an HTTP GET (if a path is given) wanting 2xx is stricter. Readiness gates the
//! replica's Service endpoint (reported up via the heartbeat); repeated failures past
//! the threshold make the agent restart the replica (self-heal). Replicas without a
//! probe are ready by default (backward-compatible).

use fleet_api::kinds::Probe;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const DEFAULT_THRESHOLD: u32 = 3;

/// Per-replica probe state: consecutive failures + current readiness.
#[derive(Default)]
pub struct Health {
    fails: BTreeMap<String, u32>,
    ready: BTreeSet<String>,
}

impl Health {
    /// Record one probe result for a replica.
    pub fn record(&mut self, replica: &str, ok: bool) {
        if ok {
            self.fails.remove(replica);
            self.ready.insert(replica.to_string());
        } else {
            *self.fails.entry(replica.to_string()).or_insert(0) += 1;
            self.ready.remove(replica);
        }
    }

    /// Forget a replica's probe state — call when the agent (re)creates its sandbox, so a fresh
    /// instance starts with a zero failure count and gets the full `failure_threshold` of startup
    /// grace. Without this, a replica that crash-looped past the threshold (e.g. a since-fixed bad
    /// config) stays "failing" and is killed on every restart before it can serve one good probe,
    /// so it never recovers without an agent bounce.
    pub fn reset(&mut self, replica: &str) {
        self.fails.remove(replica);
        self.ready.remove(replica);
    }

    pub fn is_ready(&self, replica: &str) -> bool {
        self.ready.contains(replica)
    }

    /// The currently-ready replicas (reported up so endpoints/status gate on health).
    pub fn ready_list(&self) -> Vec<String> {
        self.ready.iter().cloned().collect()
    }

    pub fn failures(&self, replica: &str) -> u32 {
        self.fails.get(replica).copied().unwrap_or(0)
    }

    /// Should this replica be restarted (failed at least `threshold` times running)?
    pub fn failing(&self, replica: &str, threshold: u32) -> bool {
        self.failures(replica) >= threshold
    }

    /// Drop state for replicas that no longer exist here.
    pub fn retain(&mut self, live: &BTreeSet<String>) {
        self.fails.retain(|k, _| live.contains(k));
        self.ready.retain(|k| live.contains(k));
    }
}

/// Probe a replica at `ip`: TCP connect to the port (readiness); with a path, an HTTP
/// GET of it expecting a 2xx status. `false` on any timeout/error.
pub async fn probe(ip: &str, p: &Probe, timeout: Duration) -> bool {
    let addr = format!("{ip}:{}", p.port);
    let Ok(Ok(mut stream)) = tokio::time::timeout(timeout, TcpStream::connect(&addr)).await else {
        return false;
    };
    let Some(path) = &p.path else {
        return true; // a successful TCP connect is the readiness signal
    };
    let req = format!("GET {path} HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n");
    let io = async {
        stream.write_all(req.as_bytes()).await.ok()?;
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).await.ok()?;
        // status line "HTTP/1.x 2xx ..." → a space then a 2
        Some(String::from_utf8_lossy(&buf[..n]).contains(" 2"))
    };
    matches!(tokio::time::timeout(timeout, io).await, Ok(Some(true)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn tracks_readiness_and_failures() {
        let mut h = Health::default();
        h.record("web-0", true);
        assert!(h.is_ready("web-0"));

        h.record("web-0", false);
        assert!(!h.is_ready("web-0"), "a failure clears readiness");
        assert_eq!(h.failures("web-0"), 1);
        h.record("web-0", false);
        assert!(h.failing("web-0", 2), "2 fails hits threshold 2");

        h.record("web-0", true); // recovery resets the counter
        assert_eq!(h.failures("web-0"), 0);
        assert!(h.is_ready("web-0"));

        h.retain(&BTreeSet::new()); // gone → forgotten
        assert!(!h.is_ready("web-0"));
    }

    /// A replica that crash-looped past the threshold must get a clean slate when its sandbox is
    /// recreated — otherwise it's killed on every restart before it can serve a good probe.
    #[test]
    fn reset_gives_a_recreated_replica_full_startup_grace() {
        let mut h = Health::default();
        h.record("web-0", true); // was ready...
        h.record("web-0", false);
        h.record("web-0", false);
        h.record("web-0", false);
        assert!(h.failing("web-0", 3), "poisoned: 3 fails hits threshold");

        h.reset("web-0"); // agent recreates the sandbox
        assert_eq!(h.failures("web-0"), 0, "fresh instance starts at zero");
        assert!(!h.failing("web-0", 3), "no longer immediately failing");
        assert!(!h.is_ready("web-0"), "not ready until re-probed");
    }

    #[tokio::test]
    async fn tcp_probe_up_and_down() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let p = Probe {
            port,
            path: None,
            failure_threshold: None,
        };
        assert!(
            probe("127.0.0.1", &p, Duration::from_millis(500)).await,
            "listener up"
        );

        drop(listener);
        let dead = Probe {
            port,
            path: None,
            failure_threshold: None,
        };
        assert!(
            !probe("127.0.0.1", &dead, Duration::from_millis(500)).await,
            "nothing listening"
        );
    }
}
