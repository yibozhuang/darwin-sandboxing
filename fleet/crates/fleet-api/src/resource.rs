// SPDX-License-Identifier: MIT

//! The generic resource envelope. Every object in the cluster — built-in or a
//! user-defined custom kind — is stored and served as an [`Object`]: a typed
//! `metadata` header plus free-form `spec` (desired, user-owned) and `status`
//! (observed, system-owned) JSON. Typed built-in kinds (see `kinds`) are just
//! helpers that (de)serialize their spec into this envelope, so the store, watch,
//! and REST layers stay fully generic and new kinds cost nothing.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The default namespace when a client omits one.
pub const DEFAULT_NAMESPACE: &str = "default";

fn default_namespace() -> String {
    DEFAULT_NAMESPACE.to_string()
}

/// Common header on every resource. `resource_version` is the cluster-global
/// monotonic revision (the Raft log index in production) used for watches and
/// optimistic concurrency; the system sets `uid`/`resource_version`/timestamps.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, JsonSchema)]
pub struct Metadata {
    pub name: String,
    #[serde(default = "default_namespace")]
    pub namespace: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    /// Monotonic cluster revision. 0 on a client-submitted create.
    #[serde(default)]
    pub resource_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_timestamp: Option<String>,
    /// Present on objects pending deletion (for finalizers, later).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deletion_timestamp: Option<String>,
}

/// The storage + wire form of any resource.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, JsonSchema)]
pub struct Object {
    // Optional on input — the URL's plural is authoritative for the kind, so
    // clients may omit these; the apiserver fills them in.
    #[serde(rename = "apiVersion", default)]
    pub api_version: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub metadata: Metadata,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub spec: serde_json::Value,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub status: serde_json::Value,
}

impl Object {
    pub fn new(kind: &str, name: &str) -> Self {
        Object {
            api_version: "core/v1".into(),
            kind: kind.to_string(),
            metadata: Metadata {
                name: name.to_string(),
                namespace: DEFAULT_NAMESPACE.to_string(),
                ..Default::default()
            },
            spec: serde_json::Value::Null,
            status: serde_json::Value::Null,
        }
    }

    /// Storage key: (kind, namespace, name). Kinds may be cluster-scoped (Node,
    /// Namespace), which by convention use the empty namespace.
    pub fn key(&self) -> Key {
        Key {
            kind: self.kind.clone(),
            namespace: self.metadata.namespace.clone(),
            name: self.metadata.name.clone(),
        }
    }

    pub fn with_spec<T: Serialize>(mut self, spec: &T) -> Self {
        self.spec = serde_json::to_value(spec).unwrap_or(serde_json::Value::Null);
        self
    }

    /// The scheduler-written `status.placement` map ({replica → node}), or empty. The
    /// service, volume, and scheduler controllers all read this same shape.
    pub fn placement(&self) -> BTreeMap<String, String> {
        self.status
            .get("placement")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default()
    }

    /// The scheduler-written `status.rolling` list — the replicas an agent is authorized
    /// to recreate right now (the cluster-wide rolling-update budget; see
    /// `kinds::AppStatus::rolling`). Empty means "roll nothing", which is the safe answer
    /// for every object that isn't a mid-roll App.
    pub fn rolling(&self) -> std::collections::BTreeSet<String> {
        self.status
            .get("rolling")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default()
    }
}

/// The identity of an object in the store.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    pub kind: String,
    pub namespace: String,
    pub name: String,
}

/// A list response: the items plus the revision to start a `watch` from.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct List {
    pub kind: String,
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub items: Vec<Object>,
    /// Watch from here to receive every change after this snapshot.
    pub resource_version: u64,
    /// Present only when `?limit=` truncated the response: pass it back as
    /// `?continue=` to fetch the next page. Absent means this is the last page, so a
    /// client loop ends without an extra empty request.
    #[serde(default, rename = "continue", skip_serializing_if = "Option::is_none")]
    pub continue_token: Option<String>,
}

/// A single change delivered on a watch stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "object", rename_all = "UPPERCASE")]
pub enum WatchEvent {
    Added(Object),
    Modified(Object),
    Deleted(Object),
}

impl WatchEvent {
    pub fn object(&self) -> &Object {
        match self {
            WatchEvent::Added(o) | WatchEvent::Modified(o) | WatchEvent::Deleted(o) => o,
        }
    }
    /// Rewrite the carried object, keeping the event kind. Exists so an egress point can
    /// transform every object on a stream — the apiserver redacts `Secret`s this way —
    /// without matching each variant and risking one being missed.
    pub fn map_object(self, f: impl FnOnce(Object) -> Object) -> Self {
        match self {
            WatchEvent::Added(o) => WatchEvent::Added(f(o)),
            WatchEvent::Modified(o) => WatchEvent::Modified(f(o)),
            WatchEvent::Deleted(o) => WatchEvent::Deleted(f(o)),
        }
    }
}
