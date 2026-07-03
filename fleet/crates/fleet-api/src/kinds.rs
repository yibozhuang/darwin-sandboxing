//! Built-in resource kinds + the kind registry.
//!
//! Typed specs are conveniences that (de)serialize into an [`Object`](crate::Object)'s
//! free-form `spec`/`status`, so the store and apiserver never need to know about
//! them. The [`registry`] drives the discovery endpoint and tells the apiserver
//! which kinds are namespaced. New built-ins are added here; user-defined kinds
//! arrive at runtime via a `ResourceDefinition` (P5) and are served generically.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// What the apiserver + web UI need to know about a kind.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KindInfo {
    pub kind: String,
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    /// Namespaced kinds live under a namespace; cluster-scoped ones (Node,
    /// Namespace) use the empty namespace.
    pub namespaced: bool,
    /// Short plural for URLs/CLI (e.g. "apps").
    pub plural: String,
}

/// The built-in kinds. Extended at runtime by ResourceDefinitions later.
pub fn registry() -> Vec<KindInfo> {
    fn k(kind: &str, plural: &str, namespaced: bool) -> KindInfo {
        KindInfo {
            kind: kind.into(),
            api_version: "core/v1".into(),
            namespaced,
            plural: plural.into(),
        }
    }
    vec![
        k("Namespace", "namespaces", false),
        k("Node", "nodes", false),
        k("App", "apps", true),
        k("Service", "services", true),
        k("Network", "networks", true),
        k("Event", "events", true),
    ]
}

/// Look up a kind by its case-insensitive plural or singular name.
pub fn resolve(name: &str) -> Option<KindInfo> {
    let n = name.to_ascii_lowercase();
    registry()
        .into_iter()
        .find(|k| k.plural == n || k.kind.to_ascii_lowercase() == n)
}

// ---- typed built-in specs (P0 subset; grow per phase) ----

/// Compute resource request/limit for a workload.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Resources {
    /// Whole/fractional cores (e.g. 0.5, 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<f64>,
    /// Bytes (accepts "512Mi"/"1Gi" via a parser later; raw bytes for now).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gpu: bool,
}

/// An App: the unit of work. Its own Service by default (name in cluster DNS).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct AppSpec {
    pub image: String,
    #[serde(default = "one")]
    pub replicas: u32,
    #[serde(default, skip_serializing_if = "Resources::is_default")]
    pub resources: Resources,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    /// Node label selector; empty = schedule anywhere.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub placement: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart: Option<String>,
}

fn one() -> u32 {
    1
}

impl Resources {
    fn is_default(&self) -> bool {
        self.cpu.is_none() && self.memory.is_none() && !self.gpu
    }
}

/// A Node's advertised capacity (set by its agent).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct NodeStatus {
    pub cpu_cores: f64,
    pub memory_bytes: u64,
    pub gpu: bool,
    pub os_version: String,
    pub ready: bool,
    pub sandbox_count: u32,
}
