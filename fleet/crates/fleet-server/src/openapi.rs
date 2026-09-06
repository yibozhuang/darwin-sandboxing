// SPDX-License-Identifier: MIT

//! OpenAPI 3.1 spec, **generated from the code** — the schemas come straight from the
//! Rust spec types via `schemars` (so they can't drift from `AppSpec` etc.), the kind
//! list comes from the registry, and the paths mirror the uniform CRUD router. Emit it
//! with `fleet openapi`; `make openapi` writes it to `docs/openapi.yaml`, and a test
//! asserts the committed file is up to date.

use schemars::gen::SchemaSettings;
use serde_json::{json, Value};

/// Component schemas derived from the Rust types (envelope + every typed spec).
fn schemas() -> Value {
    let mut gen = SchemaSettings::openapi3().into_generator();
    gen.subschema_for::<fleet_api::Object>();
    gen.subschema_for::<fleet_api::List>();
    gen.subschema_for::<fleet_api::kinds::AppSpec>();
    gen.subschema_for::<fleet_api::kinds::ServiceSpec>();
    gen.subschema_for::<fleet_api::kinds::IngressSpec>();
    gen.subschema_for::<fleet_api::kinds::VolumeSpec>();
    gen.subschema_for::<fleet_api::kinds::ConfigSpec>();
    gen.subschema_for::<fleet_api::kinds::NetworkPolicySpec>();
    // Statuses too, not just specs. `status` is the half of an object a dashboard
    // actually renders, and leaving it untyped means every consumer guesses at the
    // field names — which is how a UI ships an "Age" column that is always empty.
    gen.subschema_for::<fleet_api::kinds::AppStatus>();
    gen.subschema_for::<fleet_api::kinds::NodeSpec>();
    gen.subschema_for::<fleet_api::kinds::NodeStatus>();
    gen.subschema_for::<crate::summary::Summary>();
    gen.subschema_for::<fleet_api::kinds::NodeUsage>();
    gen.subschema_for::<fleet_api::kinds::SandboxUsage>();
    serde_json::to_value(gen.definitions()).unwrap()
}

fn ref_to(schema: &str) -> Value {
    json!({ "$ref": format!("#/components/schemas/{schema}") })
}

fn error_response() -> Value {
    json!({ "description": "Error", "content": { "application/json": {
        "schema": { "type": "object", "properties": { "error": { "type": "string" } } } } } })
}

/// The full OpenAPI document as a JSON value.
pub fn document() -> Value {
    let plurals: Vec<String> = fleet_api::kinds::registry()
        .into_iter()
        .map(|k| k.plural)
        .collect();
    let obj = json!({ "content": { "application/json": { "schema": ref_to("Object") } } });

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "fleet control-plane API",
            "version": "v1",
            "description": "Uniform REST surface over every resource kind in fleet. Generated from the code (schemars); do not edit by hand — run `make openapi`.",
        },
        "servers": [ { "url": "http://127.0.0.1:7070", "description": "Local control plane (default)" } ],
        "security": [ { "bearerAuth": [] }, {} ],
        "paths": {
            "/api/v1/kinds": { "get": {
                "summary": "List registered kinds",
                "responses": { "200": { "description": "The kinds known to this server",
                    "content": { "application/json": { "schema": { "type": "array", "items": { "type": "object" } } } } } } } },
            "/api/v1/{plural}": {
                "parameters": [ plural_param(&plurals) ],
                "get": {
                    "summary": "List objects of a kind, or watch changes",
                    "parameters": [
                        { "name": "namespace", "in": "query", "required": false, "schema": { "type": "string" } },
                        { "name": "watch", "in": "query", "required": false,
                          "description": "If true, stream changes as Server-Sent Events.",
                          "schema": { "type": "boolean", "default": false } },
                        { "name": "limit", "in": "query", "required": false,
                          "description": "Cap the number of items in the response. This bounds the RESPONSE, not the store scan — it saves serializing and shipping thousands of objects, which is what makes a large list unusable in a browser.",
                          "schema": { "type": "integer", "minimum": 1 } },
                        { "name": "continue", "in": "query", "required": false,
                          "description": "Resume token from a previous page's `continue` field. Ordering is stable ((namespace, name)), so paging is gap-free within a snapshot.",
                          "schema": { "type": "string" } },
                        { "name": "allocation", "in": "query", "required": false,
                          "description": "Nodes only: also report `status.allocated` — the CPU/memory the scheduler has committed to replicas placed on each node. Opt-in because it costs a walk of every App's placement map.",
                          "schema": { "type": "boolean", "default": false } },
                    ],
                    "responses": {
                        "200": { "description": "A list (or, with watch=true, an event-stream of objects)",
                            "content": { "application/json": { "schema": ref_to("List") }, "text/event-stream": { "schema": { "type": "string" } } } },
                        "404": error_response(),
                    } },
                "post": {
                    "summary": "Create an object",
                    "requestBody": { "required": true, "content": { "application/json": { "schema": ref_to("Object") } } },
                    "responses": { "201": { "description": "Created", "content": obj["content"].clone() },
                                   "409": error_response(), "400": error_response() } },
            },
            "/api/v1/{plural}/{namespace}/{name}": {
                "parameters": [
                    plural_param(&plurals),
                    { "name": "namespace", "in": "path", "required": true, "schema": { "type": "string" } },
                    { "name": "name", "in": "path", "required": true, "schema": { "type": "string" } },
                ],
                "get": { "summary": "Get one object",
                    "responses": { "200": obj.clone().set_desc("The object"), "404": error_response() } },
                "put": { "summary": "Replace an object",
                    "requestBody": { "required": true, "content": { "application/json": { "schema": ref_to("Object") } } },
                    "responses": { "200": obj.clone().set_desc("Updated"), "409": error_response() } },
                "delete": { "summary": "Delete an object",
                    "responses": { "200": { "description": "Deleted" }, "404": error_response() } },
            },
            "/api/v1/summary": { "get": {
                "summary": "Cluster rollup for a dashboard's landing page",
                "description": "Fixed-size counters (nodes, apps, replicas, capacity vs. allocated) plus top-N lists of degraded Apps and recent Warnings. The response does not grow with the cluster, so a browser never lists every node to draw an overview. Namespace-scoped tokens are refused: this is cluster-wide data.",
                "responses": { "200": { "description": "The rollup",
                    "content": { "application/json": { "schema": ref_to("Summary") } } },
                    "403": error_response() } } },
            "/healthz": { "get": { "summary": "Liveness probe", "security": [ {} ],
                "responses": { "200": { "description": "ok", "content": { "text/plain": { "schema": { "type": "string" } } } } } } },
            "/metrics": { "get": { "summary": "Prometheus metrics", "security": [ {} ],
                "responses": { "200": { "description": "Metrics in Prometheus text format", "content": { "text/plain": { "schema": { "type": "string" } } } } } } },
            "/heartbeat": { "post": { "summary": "Node heartbeat (agents only; in-memory, never the store)",
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "type": "object" } } } },
                "responses": { "200": { "description": "Recorded" } } } },
        },
        "components": {
            "securitySchemes": { "bearerAuth": { "type": "http", "scheme": "bearer" } },
            "schemas": schemas(),
        },
    })
}

fn plural_param(plurals: &[String]) -> Value {
    json!({
        "name": "plural", "in": "path", "required": true,
        "description": format!("The kind's plural. Built-in: {}. Plus any registered via a ResourceDefinition.", plurals.join(", ")),
        "schema": { "type": "string" },
    })
}

/// The document serialized as YAML (what `make openapi` writes to docs/openapi.yaml).
pub fn yaml() -> String {
    serde_norway::to_string(&document()).expect("serialize openapi to yaml")
}

// Small helper so `{ "200": obj.set_desc("...") }` reads cleanly above.
trait SetDesc {
    fn set_desc(self, d: &str) -> Value;
}
impl SetDesc for Value {
    fn set_desc(mut self, d: &str) -> Value {
        if let Some(m) = self.as_object_mut() {
            m.insert("description".into(), json!(d));
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_is_well_formed() {
        let doc = document();
        assert_eq!(doc["openapi"], "3.1.0");
        // schemas derived from the Rust types are present
        let schemas = &doc["components"]["schemas"];
        for s in [
            "AppSpec",
            "ServiceSpec",
            "IngressSpec",
            "NetworkPolicySpec",
            "Object",
        ] {
            assert!(
                schemas.get(s).is_some(),
                "schema {s} generated from the type"
            );
        }
        // AppSpec schema reflects the actual struct fields (drift-proof)
        let app_props = &schemas["AppSpec"]["properties"];
        for f in [
            "image",
            "replicas",
            "priority",
            "volumes",
            "health",
            "max_unavailable",
            "max_surge",
            "canary",
            "affinity",
        ] {
            assert!(
                app_props.get(f).is_some(),
                "AppSpec.{f} in the generated schema"
            );
        }
        // the kind list is generated from the registry (check the built-ins; the global
        // registry may gain custom kinds from parallel tests, so don't iterate it here)
        let plural_desc = doc["paths"]["/api/v1/{plural}"]["parameters"][0]["description"]
            .as_str()
            .unwrap();
        for plural in [
            "apps",
            "services",
            "ingresses",
            "networkpolicies",
            "nodes",
            "events",
        ] {
            assert!(plural_desc.contains(plural), "plural {plural} documented");
        }
    }

    #[test]
    fn yaml_serializes() {
        let y = yaml();
        assert!(y.contains("openapi: 3.1.0"));
        assert!(y.contains("AppSpec"));
    }
}
