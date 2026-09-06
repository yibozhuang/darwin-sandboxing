// SPDX-License-Identifier: MIT

//! `RemoteStore` — the [`Store`] trait backed by the control plane's REST API, so a
//! standalone `fleet agent` process reconciles against a *remote* control plane
//! using the exact same [`reconcile`](crate::reconcile) loop as the in-process
//! agent. The `Store` seam pays off again: swapping the backend needs no change to
//! the control logic. (P3a polls via the resync tick; SSE watch is a later add.)

use async_trait::async_trait;
use fleet_api::client::build_agent;
use fleet_api::resource::WatchEvent;
use fleet_api::store::{Result as StoreResult, WatchStream};
use fleet_api::{resolve, List, Object, Store, StoreError};
use std::collections::BTreeMap;
use std::io::BufRead;

pub struct RemoteStore {
    base: String,
    agent: ureq::Agent,
    /// When true, `watch` returns an empty stream instead of spawning an SSE thread —
    /// the reconcile loop then runs on its resync tick only. Used for running many
    /// agents in one process (scale testing) where a thread + connection per agent is
    /// prohibitive; production agents watch for immediacy.
    poll_only: bool,
}

impl RemoteStore {
    pub fn new(server: &str) -> Self {
        RemoteStore {
            base: server.trim_end_matches('/').to_string(),
            agent: build_agent(),
            poll_only: false,
        }
    }

    /// A poll-only store: no background watch thread (see `poll_only`).
    pub fn polling(server: &str) -> Self {
        let mut s = Self::new(server);
        s.poll_only = true;
        s
    }

    /// Fetch a `Secret` delivery for THIS node.
    ///
    /// A bespoke call rather than a `Store::get`, because the generic read redacts a
    /// Secret to nothing — that redaction is the point, and the delivery path is gated
    /// on placement plus this node's client certificate instead. See
    /// `fleet_server::deliver_secret`.
    pub async fn deliver_secret(
        &self,
        namespace: &str,
        name: &str,
    ) -> StoreResult<BTreeMap<String, fleet_api::envelope::Sealed>> {
        let (base, ns, name) = (self.base.clone(), namespace.to_string(), name.to_string());
        let agent = self.agent.clone();
        block(move || {
            let body: serde_json::Value = agent
                .get(&format!("{base}/api/v1/secrets/{ns}/{name}/deliver"))
                .call()
                .map_err(map_err)?
                .into_json()
                .map_err(|e| StoreError::Invalid(e.to_string()))?;
            serde_json::from_value(body.get("keys").cloned().unwrap_or_default())
                .map_err(|e| StoreError::Invalid(e.to_string()))
        })
        .await
    }

    /// A poll-only store over a caller-provided (shared) HTTP agent — lets many agents
    /// in one process share a connection pool instead of one pool each (scale testing).
    pub fn polling_with(server: &str, agent: ureq::Agent) -> Self {
        RemoteStore {
            base: server.trim_end_matches('/').to_string(),
            agent,
            poll_only: true,
        }
    }
}

fn plural(kind: &str) -> StoreResult<String> {
    resolve(kind)
        .map(|k| k.plural)
        .ok_or_else(|| StoreError::Invalid(format!("unknown kind '{kind}'")))
}

fn map_err(e: ureq::Error) -> StoreError {
    match e {
        ureq::Error::Status(404, _) => StoreError::NotFound {
            kind: String::new(),
            namespace: String::new(),
            name: String::new(),
        },
        ureq::Error::Status(409, _) => StoreError::Conflict("remote".into()),
        ureq::Error::Status(c, r) => {
            StoreError::Invalid(format!("HTTP {c}: {}", r.into_string().unwrap_or_default()))
        }
        e => StoreError::Invalid(format!("request failed: {e}")),
    }
}

/// Run a blocking ureq call on the blocking pool and flatten the join error.
async fn block<T, F>(f: F) -> StoreResult<T>
where
    F: FnOnce() -> StoreResult<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| Err(StoreError::Invalid(format!("task join: {e}"))))
}

#[async_trait]
impl Store for RemoteStore {
    async fn create(&self, obj: Object) -> StoreResult<Object> {
        let (base, p) = (self.base.clone(), plural(&obj.kind)?);
        let agent = self.agent.clone();
        block(move || {
            agent
                .post(&format!("{base}/api/v1/{p}"))
                .send_json(&obj)
                .map_err(map_err)?
                .into_json()
                .map_err(|e| StoreError::Invalid(e.to_string()))
        })
        .await
    }

    async fn get(&self, kind: &str, namespace: &str, name: &str) -> StoreResult<Object> {
        let (base, p) = (self.base.clone(), plural(kind)?);
        let (ns, name) = (namespace.to_string(), name.to_string());
        let agent = self.agent.clone();
        block(move || {
            agent
                .get(&format!("{base}/api/v1/{p}/{ns}/{name}"))
                .call()
                .map_err(map_err)?
                .into_json()
                .map_err(|e| StoreError::Invalid(e.to_string()))
        })
        .await
    }

    async fn list(&self, kind: &str, namespace: Option<&str>) -> StoreResult<List> {
        let (base, p) = (self.base.clone(), plural(kind)?);
        let ns = namespace.map(str::to_string);
        let agent = self.agent.clone();
        block(move || {
            let mut url = format!("{base}/api/v1/{p}");
            if let Some(n) = ns {
                url.push_str(&format!("?namespace={n}"));
            }
            agent
                .get(&url)
                .call()
                .map_err(map_err)?
                .into_json()
                .map_err(|e| StoreError::Invalid(e.to_string()))
        })
        .await
    }

    async fn update(&self, obj: Object) -> StoreResult<Object> {
        let (base, p) = (self.base.clone(), plural(&obj.kind)?);
        let (ns, name) = (obj.metadata.namespace.clone(), obj.metadata.name.clone());
        let agent = self.agent.clone();
        block(move || {
            agent
                .put(&format!("{base}/api/v1/{p}/{ns}/{name}"))
                .send_json(&obj)
                .map_err(map_err)?
                .into_json()
                .map_err(|e| StoreError::Invalid(e.to_string()))
        })
        .await
    }

    async fn delete(&self, kind: &str, namespace: &str, name: &str) -> StoreResult<Object> {
        let (base, p) = (self.base.clone(), plural(kind)?);
        let (ns, name) = (namespace.to_string(), name.to_string());
        let agent = self.agent.clone();
        block(move || {
            agent
                .delete(&format!("{base}/api/v1/{p}/{ns}/{name}"))
                .call()
                .map_err(map_err)?
                .into_json()
                .map_err(|e| StoreError::Invalid(e.to_string()))
        })
        .await
    }

    /// Live tail over the apiserver's SSE watch, so the reconcile loop reacts to
    /// changes immediately (the resync tick remains as a backstop). A background
    /// thread reads `data:` lines, decodes [`WatchEvent`]s, and reconnects on drop.
    fn watch(&self, kind: &str) -> WatchStream {
        if self.poll_only {
            return Box::pin(futures::stream::pending());
        }
        let Ok(p) = plural(kind) else {
            return Box::pin(futures::stream::pending());
        };
        let base = self.base.clone();
        let (tx, rx) = futures::channel::mpsc::unbounded::<WatchEvent>();
        let agent = self.agent.clone();
        std::thread::spawn(move || {
            let url = format!("{base}/api/v1/{p}?watch=true");
            loop {
                if let Ok(resp) = agent.get(&url).call() {
                    let reader = std::io::BufReader::new(resp.into_reader());
                    for line in reader.lines() {
                        let Ok(line) = line else { break };
                        if let Some(data) = line.strip_prefix("data:") {
                            if let Ok(ev) = serde_json::from_str::<WatchEvent>(data.trim()) {
                                if tx.unbounded_send(ev).is_err() {
                                    return; // receiver dropped
                                }
                            }
                        }
                    }
                }
                if tx.is_closed() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_secs(1)); // reconnect backoff
            }
        });
        Box::pin(rx)
    }
}

/// Register this node with the control plane (idempotent).
///
/// The capacity reported here is what the scheduler bin-packs against, so it must be
/// real: a missing `memory_bytes` makes the scheduler treat the node as having
/// *infinite* RAM (`unwrap_or(u64::MAX)`), so memory requests are silently ignored and
/// replicas pile onto a node until it OOMs.
pub fn register_node(
    server: &str,
    name: &str,
    address: &str,
    secrets_key: Option<&[u8]>,
) -> anyhow::Result<()> {
    let base = server.trim_end_matches('/');
    let agent = build_agent();
    let cores = std::thread::available_parallelism()
        .map(|n| n.get() as f64)
        .unwrap_or(1.0);
    let hw = crate::hwinfo::collect();
    let mut node = Object::new("Node", name);
    node.status = serde_json::json!({
        // The agent's own build. Version skew between the CLI, the control plane, and the
        // agents is invisible until something breaks — surface it in `fleet get nodes`.
        "version": env!("CARGO_PKG_VERSION"),
        "cpu_cores": cores,
        "cpu_perf_cores": hw.cpu_perf_cores,
        "cpu_eff_cores": hw.cpu_eff_cores,
        "memory_bytes": hw.memory_bytes,
        "model": hw.model,
        "chip": hw.chip,
        "gpu_cores": hw.gpu_cores,
        "accelerators": hw.accelerators,
        "links": hw.links,
        "os_version": hw.os_version,
        "os_build": hw.os_build,
        "kernel_version": hw.kernel_version,
        "arch": hw.arch,
        // This node's PUBLIC secrets key, so the control plane can pick it as a Secret
        // holder and clients can wrap for it. Public by nature — the private half never
        // leaves the Secure Enclave. Absent on a node without one, which simply makes it
        // ineligible to hold Secrets.
        "secrets_key": secrets_key.map(fleet_api::envelope::b64),
        "ready": true,
        "sandbox_count": 0,
        "heartbeat": crate::now_secs(),
        "address": address,
    });
    match agent.post(&format!("{base}/api/v1/nodes")).send_json(&node) {
        Ok(_) => tracing::info!(node = name, "registered with control plane"),
        Err(ureq::Error::Status(409, _)) => {
            // Node already exists: merge our (agent-owned) status into it, preserving
            // any operator-set spec (e.g. a cordon) across an agent restart.
            let url = format!("{base}/api/v1/nodes/default/{name}");
            let mut existing: Object = agent.get(&url).call()?.into_json()?;
            existing.status = node.status;
            agent.put(&url).send_json(&existing)?;
            tracing::info!(node = name, "re-registered with control plane");
        }
        Err(e) => anyhow::bail!("registering node: {e}"),
    }
    Ok(())
}
