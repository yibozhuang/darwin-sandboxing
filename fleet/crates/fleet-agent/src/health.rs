// SPDX-License-Identifier: MIT

//! Replica health (readiness + liveness). The agent probes each replica that declares
//! a `health` check against its own overlay IP: a TCP connect is the readiness signal,
//! an HTTP GET (if a path is given) wanting 2xx is stricter. Readiness gates the
//! replica's Service endpoint (reported up via the heartbeat); repeated failures past
//! the threshold make the agent restart the replica (self-heal). Replicas without a
//! probe are ready by default (backward-compatible).

use fleet_api::kinds::Probe;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const DEFAULT_THRESHOLD: u32 = 3;

/// Fallback reconcile cadence for the wall-clock startup grace when a `Health` is built without
/// one (tests). Production passes the real `--resync` via [`Health::new`].
const DEFAULT_PROBE_PERIOD: Duration = Duration::from_secs(2);

/// Per-replica probe state: consecutive failures, current readiness, and when the replica's
/// current sandbox generation started (for the wall-clock startup grace).
pub struct Health {
    fails: BTreeMap<String, u32>,
    ready: BTreeSet<String>,
    /// When the agent last (re)created each replica's sandbox — set by [`Self::reset`], read to
    /// grant a wall-clock startup grace. See [`Self::should_restart`].
    started: BTreeMap<String, Instant>,
    /// The reconcile cadence, so `threshold` failed probes maps to `threshold × probe_period` of
    /// wall-clock startup grace (what the operator intends when they raise `failure_threshold`).
    probe_period: Duration,
}

impl Default for Health {
    fn default() -> Self {
        Self {
            fails: BTreeMap::new(),
            ready: BTreeSet::new(),
            started: BTreeMap::new(),
            probe_period: DEFAULT_PROBE_PERIOD,
        }
    }
}

impl Health {
    /// Build with the real reconcile cadence, so the startup grace is measured in wall-clock.
    pub fn new(probe_period: Duration) -> Self {
        Self {
            probe_period,
            ..Default::default()
        }
    }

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
        // Start the wall-clock grace clock now. reset() is called the moment the agent's
        // rt.start returns (the sandbox's process is up), so this is "sandbox started".
        self.started.insert(replica.to_string(), Instant::now());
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

    /// Has this replica failed at least `threshold` probes in a row?
    pub fn failing(&self, replica: &str, threshold: u32) -> bool {
        self.failures(replica) >= threshold
    }

    /// Whether the agent should restart this replica for failing its health check.
    ///
    /// Failing `threshold` probes is necessary but NOT sufficient: the replica must also have had
    /// its full **wall-clock** startup grace (`probe_period × threshold`) since its sandbox
    /// started. This guards against a crash-loop when a replica is slow to become ready: if one
    /// reconcile blocks long enough (a slow sandbox start can take tens of seconds), the timer
    /// then fires its missed ticks back-to-back, bursting `threshold` failed probes in
    /// milliseconds and collapsing the intended grace to an instant — so a replica that was
    /// starting up fine gets killed and restarted forever. Anchoring the grace to wall-clock since
    /// "sandbox started" makes a burst harmless: a still-starting replica is left alone until it
    /// becomes ready (a good probe clears its failures) or the real grace genuinely elapses.
    ///
    /// A replica with no start record (adopted on agent restart, never reset here) is treated as
    /// long-running — restart immediately on `threshold`, as before.
    pub fn should_restart(&self, replica: &str, threshold: u32) -> bool {
        if self.is_ready(replica) || !self.failing(replica, threshold) {
            return false;
        }
        match self.started.get(replica) {
            Some(t) => t.elapsed() >= self.probe_period.saturating_mul(threshold),
            None => true,
        }
    }

    /// Drop state for replicas that no longer exist here.
    pub fn retain(&mut self, live: &BTreeSet<String>) {
        self.fails.retain(|k, _| live.contains(k));
        self.ready.retain(|k| live.contains(k));
        self.started.retain(|k, _| live.contains(k));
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

    /// A burst of failed probes right after a sandbox starts must NOT restart it: the wall-clock
    /// startup grace hasn't elapsed. This is the crash-loop fix — a slow reconcile lets the timer
    /// fire missed ticks back-to-back, hammering a still-starting replica with failures in
    /// milliseconds; anchoring the grace to wall-clock keeps that from killing it.
    #[test]
    fn burst_of_failures_within_startup_grace_does_not_restart() {
        // period 10s, threshold 3 -> 30s of wall-clock grace; the burst below takes microseconds.
        let mut h = Health::new(Duration::from_secs(10));
        h.reset("app-0"); // sandbox just started; grace clock begins now

        for _ in 0..50 {
            h.record("app-0", false); // still starting up — a burst of failing probes
        }
        assert!(
            h.failing("app-0", 3),
            "the burst did trip the raw failure threshold"
        );
        assert!(
            !h.should_restart("app-0", 3),
            "but it must NOT restart: still inside the wall-clock startup grace"
        );

        // Once it becomes ready, a good probe clears the failures — never restarted.
        h.record("app-0", true);
        assert!(h.is_ready("app-0"));
        assert!(!h.should_restart("app-0", 3));
    }

    /// A replica with no start record (e.g. adopted after an agent restart) is treated as
    /// long-running: `threshold` failures restarts it immediately, no grace to wait out.
    #[test]
    fn adopted_replica_without_start_record_restarts_on_threshold() {
        let mut h = Health::new(Duration::from_secs(10));
        for _ in 0..3 {
            h.record("web-0", false);
        }
        assert!(
            h.should_restart("web-0", 3),
            "no start record -> not in startup grace -> restart on threshold"
        );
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
        // The freed ephemeral port can be handed straight to another test running in
        // parallel, which would make this probe legitimately succeed. That is a race in
        // the test, not a bug in `probe`, so retry with a fresh port rather than either
        // failing spuriously or weakening the assertion to "eventually false".
        let mut down = false;
        for _ in 0..10 {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let free = l.local_addr().unwrap().port();
            drop(l);
            let dead = Probe {
                port: free,
                path: None,
                failure_threshold: None,
            };
            if !probe("127.0.0.1", &dead, Duration::from_millis(500)).await {
                down = true;
                break;
            }
        }
        assert!(
            down,
            "probe must report a port with nothing listening as down"
        );
    }
}
