// SPDX-License-Identifier: MIT

//! The control-plane cluster under test: real `fleet server` processes (Raft), spawned
//! and joined via the actual `--join` flow, torn down on Drop. Supports voters (write
//! quorum) plus non-voting learners (read replicas), so agents can spread their read
//! load across all of them while writes/heartbeats go to the leader.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub struct Cluster {
    children: Vec<Child>,
    base_dir: PathBuf,
    leader: String,
    urls: Vec<String>, // every member (voters + learners) — all can serve reads
}

impl Cluster {
    pub async fn start(bin: &Path, voters: usize, learners: usize) -> Result<Cluster> {
        anyhow::ensure!(voters >= 1, "need at least 1 voter");
        let total = voters + learners;
        // One directory per CLUSTER, not per process: two `Cluster`s can be alive at once
        // (a migration builds the target while the source keeps serving). Keying this on the
        // pid alone made them collide three ways — the second cluster's `remove_dir_all`
        // below wiped the first's raft log, both clusters' node 0 wrote the same `cp0` data
        // dir, and destroying either deleted the other's state.
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let base =
            std::env::temp_dir().join(format!("fleet-scale-cp-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ports: Vec<u16> = (0..total).map(|_| free_port()).collect();
        let urls: Vec<String> = ports
            .iter()
            .map(|p| format!("http://127.0.0.1:{p}"))
            .collect();
        let leader = urls[0].clone();

        let mut children = Vec::new();
        // node 0 bootstraps
        children.push(spawn_server(bin, ports[0], &base.join("cp0"), None, false)?);
        // Generous startup waits, for the same reason the Raft election timeouts are: a
        // cluster does not always come up on an idle machine. This one may be cold-starting
        // while another cluster and every simulated agent are still running, so it competes
        // with all of them for CPU. The waits return as soon as the node answers, so the
        // slack costs nothing when startup is fast and only buys headroom when it isn't.
        wait_healthz(&leader, Duration::from_secs(60)).await?;
        // remaining voters join the quorum, then learners join as read replicas
        for (i, &port) in ports.iter().enumerate().skip(1) {
            let is_learner = i >= voters;
            children.push(spawn_server(
                bin,
                port,
                &base.join(format!("cp{i}")),
                Some(&leader),
                is_learner,
            )?);
        }
        if voters > 1 {
            wait_members(&leader, voters, Duration::from_secs(90)).await?;
        }
        // wait for every node (learners included) to be reachable + settle
        for u in &urls[1..] {
            wait_healthz(u, Duration::from_secs(60)).await?;
        }
        if learners > 0 {
            tokio::time::sleep(Duration::from_secs(1)).await; // let learners catch up
        }
        Ok(Cluster {
            children,
            base_dir: base,
            leader,
            urls,
        })
    }

    pub fn leader(&self) -> &str {
        &self.leader
    }

    /// Stop every control-plane process and delete their state, as a total loss of the
    /// control plane would. The `Cluster` is consumed: what comes back is a different
    /// cluster, on different ports and different directories, sharing nothing with this
    /// one — which is the point of the restore drill.
    pub fn destroy(mut self) {
        for c in &mut self.children {
            let _ = c.kill();
            let _ = c.wait();
        }
        self.children.clear();
        let _ = std::fs::remove_dir_all(&self.base_dir);
        // Already cleaned; stop Drop from repeating it.
        self.base_dir = PathBuf::from("/nonexistent");
    }

    /// Members agents send *read* traffic to — everyone **except the leader** when
    /// there's more than one node, so the leader is reserved for writes + heartbeats
    /// (the heavy per-reconcile app-list reads are the followers'/learners' job). With a
    /// single node it's the leader itself.
    pub fn read_urls(&self) -> &[String] {
        if self.urls.len() > 1 {
            &self.urls[1..]
        } else {
            &self.urls
        }
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for c in &mut self.children {
            let _ = c.kill();
            let _ = c.wait();
        }
        // Keep the data dirs (incl. each node's stderr.log) when diagnosing.
        if std::env::var("FLEET_SCALE_KEEP").is_err() {
            let _ = std::fs::remove_dir_all(&self.base_dir);
        } else {
            eprintln!(
                "control-plane data + logs kept at {}",
                self.base_dir.display()
            );
        }
    }
}

fn spawn_server(
    bin: &Path,
    port: u16,
    dir: &Path,
    join: Option<&str>,
    learner: bool,
) -> Result<Child> {
    std::fs::create_dir_all(dir)?;
    let mut cmd = Command::new(bin);
    // Isolate from the developer's ambient `~/.fleet/config.toml`. `fleet server` loads that
    // config into its env at startup (server/token/CA), so a machine pointed at a real TLS
    // cluster would inject `FLEET_CA` (making these plain-HTTP raft peers dial each other over
    // https — replication fails, no quorum) and `FLEET_TOKEN` (turning on auth the mock agents
    // don't present — 401s). Pointing `FLEET_HOME` at an empty scratch dir means no config is
    // found, so the test cluster is always clean regardless of the host's fleet config.
    cmd.env("FLEET_HOME", dir);
    cmd.arg("server")
        .arg("--raft")
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--data-dir")
        .arg(dir);
    if let Some(leader) = join {
        cmd.arg("--join").arg(leader);
        if learner {
            cmd.arg("--learner");
        }
    }
    cmd.stdout(Stdio::null());
    // Capture stderr so a control-plane panic/OOM is diagnosable (dir/stderr.log).
    match std::fs::File::create(dir.join("stderr.log")) {
        Ok(f) => {
            cmd.stderr(Stdio::from(f));
        }
        Err(_) => {
            cmd.stderr(Stdio::null());
        }
    }
    cmd.spawn().context("spawn fleet server")
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn get(url: &str) -> Option<serde_json::Value> {
    let u = url.to_string();
    tokio::task::spawn_blocking(move || ureq::get(&u).call().ok().and_then(|r| r.into_json().ok()))
        .await
        .unwrap()
}

async fn wait_healthz(base: &str, timeout: Duration) -> Result<()> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        let u = format!("{base}/healthz");
        let ok = tokio::task::spawn_blocking(move || ureq::get(&u).call().is_ok())
            .await
            .unwrap();
        if ok {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("control-plane node did not become healthy: {base}")
}

async fn wait_members(leader: &str, voters: usize, timeout: Duration) -> Result<()> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Some(status) = get(&format!("{leader}/raft/status")).await {
            let members = status
                .get("members")
                .and_then(|m| m.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            let has_leader = status.get("leader").map(|l| !l.is_null()).unwrap_or(false);
            if members >= voters && has_leader {
                return Ok(());
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    anyhow::bail!("raft cluster did not reach {voters} voters")
}
