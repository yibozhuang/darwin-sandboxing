//! HTTP helpers against the control plane: deploy/scale apps, run CLI ops, and poll
//! `/metrics` for the scaling signals we assert on.

use anyhow::{Context, Result};
use std::time::{Duration, Instant};

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(Duration::from_secs(10)).build()
}

/// One metric value from the control plane's Prometheus `/metrics` (0.0 if absent).
/// `label` optionally matches a `{...label...}` on the line (e.g. `state="ready"`).
pub fn read_metric(cp: &str, name: &str, label: Option<&str>) -> f64 {
    let Ok(resp) = agent().get(&format!("{cp}/metrics")).call() else {
        return 0.0;
    };
    let body = resp.into_string().unwrap_or_default();
    for line in body.lines() {
        if line.starts_with('#') || !line.starts_with(name) {
            continue;
        }
        if let Some(l) = label {
            if !line.contains(l) {
                continue;
            }
        }
        if let Some(v) = line.rsplit(' ').next().and_then(|v| v.parse::<f64>().ok()) {
            return v;
        }
    }
    0.0
}

async fn poll<F: Fn() -> bool>(f: F, timeout: Duration) {
    let start = Instant::now();
    while start.elapsed() < timeout && !f() {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

pub async fn wait_metric(cp: &str, name: &str, at_least: f64, timeout: Duration) {
    poll(|| read_metric(cp, name, None) >= at_least, timeout).await;
}

/// Wait until at least `want` nodes are ready. Returns the count reached.
pub async fn wait_ready_nodes(cp: &str, want: usize, timeout: Duration) -> usize {
    poll(|| read_metric(cp, "fleet_nodes", Some("state=\"ready\"")) as usize >= want, timeout).await;
    read_metric(cp, "fleet_nodes", Some("state=\"ready\"")) as usize
}

/// Wait until ready nodes drop to at most `target` (used after killing agents).
pub async fn wait_ready_at_most(cp: &str, target: usize, timeout: Duration) -> usize {
    poll(|| (read_metric(cp, "fleet_nodes", Some("state=\"ready\"")) as usize) <= target, timeout).await;
    read_metric(cp, "fleet_nodes", Some("state=\"ready\"")) as usize
}

/// Wait until placed/ready replicas converge to exactly `want` (works for scale up,
/// scale down, and reschedule — all settle at the desired total).
pub async fn wait_placed(cp: &str, want: u32, timeout: Duration) -> u32 {
    poll(|| read_metric(cp, "fleet_replicas_ready", None) as u32 == want, timeout).await;
    read_metric(cp, "fleet_replicas_ready", None) as u32
}

/// Create `n` Apps, each with `replicas` (a port so a Service is created too).
pub fn deploy_apps(cp: &str, n: usize, replicas: u32) -> Result<()> {
    let a = agent();
    for i in 0..n {
        let body = serde_json::json!({
            "kind": "App",
            "metadata": { "name": format!("app-{i:03}") },
            "spec": { "image": "mock:1", "replicas": replicas, "ports": [8080] }
        });
        a.post(&format!("{cp}/api/v1/apps")).send_json(body).with_context(|| format!("create app-{i:03}"))?;
    }
    Ok(())
}

/// Set every App's replica count to `replicas` (PUT), retrying on version conflicts
/// (controllers update App status concurrently under load).
pub fn scale_all(cp: &str, n: usize, replicas: u32) -> Result<()> {
    let a = agent();
    for i in 0..n {
        let url = format!("{cp}/api/v1/apps/default/app-{i:03}");
        for _ in 0..8 {
            let mut obj: serde_json::Value = a.get(&url).call()?.into_json()?;
            obj["spec"]["replicas"] = serde_json::json!(replicas);
            match a.put(&url).send_json(obj) {
                Ok(_) => break,
                Err(ureq::Error::Status(409, _)) => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(())
}

/// Set a node's cordon/drain flags directly over the API (fast for bulk ops), retrying
/// on version conflict since the scheduler updates Node status concurrently.
pub fn set_node_flags(cp: &str, node: &str, unschedulable: bool, draining: bool) -> Result<()> {
    let a = agent();
    let url = format!("{cp}/api/v1/nodes/default/{node}");
    for _ in 0..8 {
        let mut obj: serde_json::Value = a.get(&url).call()?.into_json()?;
        obj["spec"]["unschedulable"] = serde_json::json!(unschedulable);
        obj["spec"]["draining"] = serde_json::json!(draining);
        match a.put(&url).send_json(obj) {
            Ok(_) => return Ok(()),
            Err(ureq::Error::Status(409, _)) => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!("node {node} kept changing under concurrent updates")
}

/// Print the control plane's key scaling metrics.
pub async fn snapshot(cp: &str) {
    let ready = read_metric(cp, "fleet_nodes", Some("state=\"ready\"")) as u64;
    let notready = read_metric(cp, "fleet_nodes", Some("state=\"notready\"")) as u64;
    let apps = read_metric(cp, "fleet_apps", None) as u64;
    let desired = read_metric(cp, "fleet_replicas_desired", None) as u64;
    let running = read_metric(cp, "fleet_replicas_ready", None) as u64;
    let pending = read_metric(cp, "fleet_replicas_pending", None) as u64;
    let reqs = read_metric(cp, "fleet_http_requests_total", Some("class=\"2xx\"")) as u64;
    println!(
        "  metrics: nodes ready={ready} notready={notready} | apps={apps} replicas {running}/{desired} (pending {pending}) | http 2xx={reqs}"
    );
}
