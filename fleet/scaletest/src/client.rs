//! HTTP helpers against the control plane: deploy/scale apps, run CLI ops, and poll
//! `/metrics` for the scaling signals we assert on.

// This module wraps `ureq`, whose `Error` enum is large; propagating it in `Result`s is
// intentional (boxing every call would be churn for no runtime benefit).
#![allow(clippy::result_large_err)]

use anyhow::{Context, Result};
use std::io::Read;
use std::time::{Duration, Instant};

/// One shared HTTP agent for all the tool's admin operations (deploy/scale/drain/metrics),
/// so they reuse keep-alive connections instead of opening a fresh pool per call — which
/// exhausts client ephemeral ports (os error 49) during a drain's retry storm.
fn agent() -> ureq::Agent {
    static A: std::sync::OnceLock<ureq::Agent> = std::sync::OnceLock::new();
    A.get_or_init(|| {
        ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(30))
            .max_idle_connections(128)
            .max_idle_connections_per_host(128)
            .build()
    })
    .clone()
}

/// GET an object, apply `edit`, PUT it — retrying on *any* transient failure (409
/// conflicts from concurrent controller writes, or timeouts from a busy control plane),
/// with backoff. Under a drain the scheduler rewrites the node repeatedly, so this may
/// take several tries.
fn get_edit_put(a: &ureq::Agent, url: &str, edit: impl Fn(&mut serde_json::Value)) -> Result<()> {
    let mut last = String::new();
    for attempt in 0..40u64 {
        match a
            .get(url)
            .call()
            .and_then(|r| Ok(r.into_json::<serde_json::Value>()?))
        {
            Ok(mut obj) => {
                edit(&mut obj);
                match a.put(url).send_json(obj) {
                    Ok(_) => return Ok(()),
                    Err(e) => last = e.to_string(),
                }
            }
            Err(e) => last = e.to_string(),
        }
        std::thread::sleep(Duration::from_millis(25 * (attempt + 1).min(20)));
    }
    anyhow::bail!("{url} did not settle after retries: {last}")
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
    poll(
        || read_metric(cp, "fleet_nodes", Some("state=\"ready\"")) as usize >= want,
        timeout,
    )
    .await;
    read_metric(cp, "fleet_nodes", Some("state=\"ready\"")) as usize
}

/// Wait until ready nodes drop to at most `target` (used after killing agents).
pub async fn wait_ready_at_most(cp: &str, target: usize, timeout: Duration) -> usize {
    poll(
        || (read_metric(cp, "fleet_nodes", Some("state=\"ready\"")) as usize) <= target,
        timeout,
    )
    .await;
    read_metric(cp, "fleet_nodes", Some("state=\"ready\"")) as usize
}

/// Wait until placed/ready replicas converge to exactly `want` (works for scale up,
/// scale down, and reschedule — all settle at the desired total).
pub async fn wait_placed(cp: &str, want: u32, timeout: Duration) -> u32 {
    poll(
        || read_metric(cp, "fleet_replicas_ready", None) as u32 == want,
        timeout,
    )
    .await;
    read_metric(cp, "fleet_replicas_ready", None) as u32
}

/// Take a cluster backup (`GET /api/v1/snapshot`) and return the raw bytes.
pub fn take_snapshot(cp: &str) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    agent()
        .get(&format!("{cp}/api/v1/snapshot"))
        .call()
        .context("GET /api/v1/snapshot")?
        .into_reader()
        .read_to_end(&mut buf)?;
    Ok(buf)
}

/// A quick census of what a snapshot holds, so a restore can be checked object by object
/// rather than on a single count that could hide a whole kind going missing.
pub fn census(snapshot: &[u8]) -> Result<std::collections::BTreeMap<String, usize>> {
    let v: serde_json::Value = serde_json::from_slice(snapshot)?;
    let mut out = std::collections::BTreeMap::new();
    for o in v["objects"].as_array().cloned().unwrap_or_default() {
        if let Some(k) = o["kind"].as_str() {
            *out.entry(k.to_string()).or_insert(0) += 1;
        }
    }
    Ok(out)
}

/// The same census taken from a LIVE cluster, for comparing against a snapshot's.
pub fn live_census(cp: &str) -> Result<std::collections::BTreeMap<String, usize>> {
    census(&take_snapshot(cp)?)
}

/// Replay a snapshot into a cluster, exactly as `fleet restore` does: namespaces and
/// nodes first, resourceVersion stripped, already-present objects skipped.
pub fn restore_snapshot(cp: &str, snapshot: &[u8]) -> Result<(usize, usize)> {
    let a = agent();
    let v: serde_json::Value = serde_json::from_slice(snapshot)?;
    let mut objs = v["objects"].as_array().cloned().unwrap_or_default();
    objs.sort_by_key(|o| match o["kind"].as_str().unwrap_or("") {
        "Namespace" => 0,
        "Node" => 1,
        "Trustee" => 2,
        _ => 3,
    });
    let (mut ok, mut skipped) = (0usize, 0usize);
    for mut o in objs {
        let kind = o["kind"].as_str().unwrap_or_default().to_string();
        let Some(info) = fleet_api::resolve(&kind) else {
            continue;
        };
        let ns = o["metadata"]["namespace"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_string();
        // The old cluster's Raft index means nothing here.
        o["metadata"]["resource_version"] = serde_json::json!(0);
        match a
            .post(&format!("{cp}/api/v1/{}/{ns}", info.plural))
            .send_json(o)
        {
            Ok(_) => ok += 1,
            Err(_) => skipped += 1,
        }
    }
    Ok((ok, skipped))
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
        a.post(&format!("{cp}/api/v1/apps"))
            .send_json(body)
            .with_context(|| format!("create app-{i:03}"))?;
    }
    Ok(())
}

/// Set every App's replica count to `replicas` (PUT), retrying on version conflicts
/// (controllers update App status concurrently under load).
pub fn scale_all(cp: &str, n: usize, replicas: u32) -> Result<()> {
    let a = agent();
    for i in 0..n {
        let url = format!("{cp}/api/v1/apps/default/app-{i:03}");
        get_edit_put(&a, &url, |obj| {
            obj["spec"]["replicas"] = serde_json::json!(replicas)
        })?;
    }
    Ok(())
}

/// Set a node's cordon/drain flags directly over the API (fast for bulk ops), retrying
/// on conflict/timeout since the scheduler updates Node status concurrently.
pub fn set_node_flags(cp: &str, node: &str, unschedulable: bool, draining: bool) -> Result<()> {
    let a = agent();
    let url = format!("{cp}/api/v1/nodes/default/{node}");
    get_edit_put(&a, &url, |obj| {
        obj["spec"]["unschedulable"] = serde_json::json!(unschedulable);
        obj["spec"]["draining"] = serde_json::json!(draining);
    })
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
