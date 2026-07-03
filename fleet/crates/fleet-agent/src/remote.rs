//! `RemoteStore` — the [`Store`] trait backed by the control plane's REST API, so a
//! standalone `fleet agent` process reconciles against a *remote* control plane
//! using the exact same [`reconcile`](crate::reconcile) loop as the in-process
//! agent. The `Store` seam pays off again: swapping the backend needs no change to
//! the control logic. (P3a polls via the resync tick; SSE watch is a later add.)

use async_trait::async_trait;
use fleet_api::store::{Result as StoreResult, WatchStream};
use fleet_api::{resolve, List, Object, Store, StoreError};

pub struct RemoteStore {
    base: String,
}

impl RemoteStore {
    pub fn new(server: &str) -> Self {
        RemoteStore {
            base: server.trim_end_matches('/').to_string(),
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
        block(move || {
            ureq::post(&format!("{base}/api/v1/{p}"))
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
        block(move || {
            ureq::get(&format!("{base}/api/v1/{p}/{ns}/{name}"))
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
        block(move || {
            let mut url = format!("{base}/api/v1/{p}");
            if let Some(n) = ns {
                url.push_str(&format!("?namespace={n}"));
            }
            ureq::get(&url)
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
        block(move || {
            ureq::put(&format!("{base}/api/v1/{p}/{ns}/{name}"))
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
        block(move || {
            ureq::delete(&format!("{base}/api/v1/{p}/{ns}/{name}"))
                .call()
                .map_err(map_err)?
                .into_json()
                .map_err(|e| StoreError::Invalid(e.to_string()))
        })
        .await
    }

    /// Poll-driven for now: never yields, so the reconcile loop runs on its resync
    /// tick. A REST SSE watch (immediate reaction) is a later optimization.
    fn watch(&self, _kind: &str) -> WatchStream {
        Box::pin(futures::stream::pending())
    }
}

/// Register this node with the control plane (idempotent). Reports basic capacity;
/// richer capacity + heartbeat/lease come with the scheduler phase.
pub fn register_node(server: &str, name: &str) -> anyhow::Result<()> {
    let base = server.trim_end_matches('/');
    let cores = std::thread::available_parallelism()
        .map(|n| n.get() as f64)
        .unwrap_or(1.0);
    let mut node = Object::new("Node", name);
    node.status = serde_json::json!({
        "cpu_cores": cores,
        "os_version": std::env::consts::OS,
        "ready": true,
        "sandbox_count": 0,
        "heartbeat": crate::now_secs(),
    });
    match ureq::post(&format!("{base}/api/v1/nodes")).send_json(&node) {
        Ok(_) => tracing::info!(node = name, "registered with control plane"),
        Err(ureq::Error::Status(409, _)) => {
            ureq::put(&format!("{base}/api/v1/nodes/default/{name}")).send_json(&node)?;
            tracing::info!(node = name, "re-registered with control plane");
        }
        Err(e) => anyhow::bail!("registering node: {e}"),
    }
    Ok(())
}
