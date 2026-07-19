//! The `fleet` CLI client: a thin, synchronous REST client over the apiserver so
//! the orchestrator is usable from the command line — `get`, `apply -f`, `delete`,
//! `scale`. Manifests are YAML or JSON (both parse via the YAML reader). Kept
//! deliberately simple; the web UI uses the same REST surface.

// This module wraps `ureq`, whose `Error` enum is large; propagating it in `Result`s is
// intentional (boxing every call would be churn for no runtime benefit).
#![allow(clippy::result_large_err)]

use anyhow::{bail, Context, Result};
use fleet_api::{resolve, List, Object};

pub struct Client {
    base: String,
    agent: ureq::Agent,
}

impl Client {
    pub fn new(server: &str) -> Self {
        let c = Client {
            base: server.trim_end_matches('/').to_string(),
            agent: fleet_api::client::build_agent(),
        };
        c.sync_kinds(); // learn any custom (ResourceDefinition) kinds from the server
        c
    }

    /// Best-effort: register the server's kinds locally so custom resources resolve.
    /// Refresh the local kind registry from the server (picks up kinds registered via
    /// ResourceDefinitions). Best-effort.
    pub fn sync_kinds(&self) {
        if let Ok(r) = self
            .agent
            .get(&format!("{}/api/v1/kinds", self.base))
            .call()
        {
            if let Ok(kinds) = r.into_json::<Vec<fleet_api::kinds::KindInfo>>() {
                for k in kinds {
                    fleet_api::register(k);
                }
            }
        }
    }

    /// After applying a ResourceDefinition, wait (briefly) for the server to register
    /// its kind, re-syncing the local registry so subsequent resources of that kind
    /// resolve. Returns true once `plural` is known.
    pub fn await_kind(&self, plural: &str) -> bool {
        for _ in 0..40 {
            self.sync_kinds();
            if fleet_api::resolve(plural).is_some() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(75));
        }
        false
    }

    fn plural(kind: &str) -> Result<String> {
        resolve(kind)
            .map(|k| k.plural)
            .with_context(|| format!("unknown kind '{kind}'"))
    }

    fn item_url(&self, plural: &str, ns: &str, name: &str) -> String {
        format!("{}/api/v1/{plural}/{ns}/{name}", self.base)
    }

    /// `get <kind> [name]` — one object or a list, as a table.
    pub fn get(&self, kind: &str, name: Option<&str>, ns: &str) -> Result<()> {
        // `replicas` is a client-side view, not a stored kind: it flattens each App's
        // status.placement (replica -> node) into one row per replica, so you can see
        // where each replica landed. `fleet get replicas [app]` narrows to one App. This
        // is the same placement map the apiserver uses to proxy `logs`/`exec`, so it
        // always reflects where a replica actually runs.
        if matches!(kind.to_ascii_lowercase().as_str(), "replica" | "replicas") {
            let apps = match name {
                Some(app) => vec![self
                    .agent
                    .get(&self.item_url("apps", ns, app))
                    .call()
                    .map_err(nice)?
                    .into_json::<Object>()?],
                None => {
                    self.agent
                        .get(&format!("{}/api/v1/apps?namespace={ns}", self.base))
                        .call()
                        .map_err(nice)?
                        .into_json::<List>()?
                        .items
                }
            };
            print!("{}", render_replicas(&apps));
            return Ok(());
        }
        let plural = Self::plural(kind)?;
        let canon = resolve(kind).unwrap().kind;
        let items = match name {
            Some(n) => vec![self
                .agent
                .get(&self.item_url(&plural, ns, n))
                .call()
                .map_err(nice)?
                .into_json::<Object>()?],
            None => {
                // Scope the list to the selected namespace for namespaced kinds;
                // cluster-scoped kinds (Node, Namespace) list across the cluster.
                let mut url = format!("{}/api/v1/{plural}", self.base);
                if resolve(kind).map(|k| k.namespaced).unwrap_or(true) {
                    url.push_str(&format!("?namespace={ns}"));
                }
                self.agent
                    .get(&url)
                    .call()
                    .map_err(nice)?
                    .into_json::<List>()?
                    .items
            }
        };
        print_table(&canon, &items);
        Ok(())
    }

    /// `exec <app> -- <cmd>` — run a command in one of the App's replicas.
    ///
    /// Goes through the apiserver, which authenticates us and proxies to the node. The
    /// client never contacts a node directly: node endpoints are reachable on the network
    /// and `/exec` runs arbitrary commands, so only the control plane may call them.
    pub fn exec(&self, app: &str, cmd: &[String], ns: &str) -> Result<()> {
        let out = self
            .agent
            .post(&format!("{}/api/v1/apps/{ns}/{app}/exec", self.base))
            .send_json(cmd)
            .map_err(nice)?
            .into_string()
            .unwrap_or_default();
        print!("{out}");
        Ok(())
    }

    /// `raft` — show the control plane's Raft cluster status.
    pub fn raft_status(&self) -> Result<()> {
        match self.agent.get(&format!("{}/raft/status", self.base)).call() {
            Ok(r) => {
                let s: serde_json::Value = r.into_json()?;
                let g = |k: &str| s.get(k).cloned().unwrap_or(serde_json::Value::Null);
                println!("ID:      {}", g("id"));
                println!("Role:    {}", g("state").as_str().unwrap_or("?"));
                println!("Term:    {}", g("term"));
                println!("Leader:  {}", g("leader"));
                println!("LastLog: {}", g("lastLog"));
                let members = g("members");
                let m = members
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .map(|v| v.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                println!("Members: [{m}]");
            }
            Err(_) => println!("control plane is not running in --raft mode"),
        }
        Ok(())
    }

    /// `raft remove <id>` — drop a node from the cluster.
    pub fn raft_remove(&self, id: u64) -> Result<()> {
        let resp = self
            .agent
            .post(&format!("{}/raft/leave", self.base))
            .send_json(serde_json::json!({ "id": id }))
            .map_err(nice)?
            .into_string()
            .unwrap_or_default();
        if resp.contains("Err") {
            bail!("remove failed: {resp}");
        }
        println!("node {id} removed from the cluster");
        Ok(())
    }

    /// `logs <app>` — every replica's output.
    ///
    /// Goes through the apiserver, which authenticates us, resolves the App's placement,
    /// and proxies to each node. The client never contacts a node directly.
    pub fn logs(&self, app: &str, ns: &str) -> Result<()> {
        let out = self
            .agent
            .get(&format!("{}/api/v1/apps/{ns}/{app}/logs", self.base))
            .call()
            .map_err(nice)?
            .into_string()
            .unwrap_or_default();
        print!("{out}");
        Ok(())
    }

    /// The control plane's version, if we can reach and authenticate to one.
    ///
    /// `Ok(None)` means "no control plane answered" (not configured, down, or we lack a
    /// token) — that's normal for a bare `fleet version`, so it must not read as an error.
    pub fn server_version(&self) -> Option<String> {
        self.agent
            .get(&format!("{}/api/v1/version", self.base))
            .call()
            .ok()?
            .into_json::<serde_json::Value>()
            .ok()?
            .get("version")?
            .as_str()
            .map(String::from)
    }

    /// `describe <kind> <name>` — full detail of one object + its related events.
    pub fn describe(&self, kind: &str, name: &str, ns: &str) -> Result<()> {
        let plural = Self::plural(kind)?;
        let canon = resolve(kind).unwrap().kind;
        let obj: Object = self
            .agent
            .get(&self.item_url(&plural, ns, name))
            .call()
            .map_err(nice)?
            .into_json()?;
        println!("Name:       {}", obj.metadata.name);
        // Cluster-scoped kinds (Node, Namespace) don't live in a namespace — printing
        // "Namespace: default" for them is worse than noise, it's wrong.
        if resolve(kind).map(|k| k.namespaced).unwrap_or(true) {
            println!("Namespace:  {}", obj.metadata.namespace);
        }
        println!("Kind:       {}", obj.kind);
        // The build actually running out there, so skew is visible where you look for it.
        if let Some(v) = obj.status.get("version").and_then(|v| v.as_str()) {
            println!("Version:    {v}");
        }
        if !obj.metadata.labels.is_empty() {
            println!("Labels:     {:?}", obj.metadata.labels);
        }
        println!("Age:        {}", age(&obj));
        if !obj.spec.is_null() {
            println!("Spec:\n{}", indent(&obj.spec));
        }
        // A Node's status is machine-readable capacity (raw bytes for the scheduler); show
        // an operator the readable version instead of a JSON blob. Everything is still in
        // the API for scripts.
        if canon == "Node" {
            print_node_status(&obj.status);
        } else if !obj.status.is_null() {
            println!("Status:\n{}", indent(&obj.status));
        }
        // Related events (best-effort; empty if the events endpoint is unavailable).
        if let Ok(list) = self
            .agent
            .get(&format!("{}/api/v1/events", self.base))
            .call()
            .and_then(|r| r.into_json::<List>().map_err(Into::into))
        {
            let mut related: Vec<&Object> = list
                .items
                .iter()
                .filter(|e| {
                    e.spec.get("involvedObject").is_some_and(|i| {
                        i.get("kind").and_then(|v| v.as_str()) == Some(canon.as_str())
                            && i.get("name").and_then(|v| v.as_str()) == Some(name)
                    })
                })
                .collect();
            if !related.is_empty() {
                related.sort_by_key(|e| e.metadata.creation_timestamp.clone());
                println!("Events:");
                for e in related {
                    println!(
                        "  {:<6} {:<14} {}",
                        age(e),
                        e.spec.get("reason").and_then(|v| v.as_str()).unwrap_or("-"),
                        e.spec.get("message").and_then(|v| v.as_str()).unwrap_or("")
                    );
                }
            }
        }
        Ok(())
    }

    /// `apply -f <file>` — create, or update if it already exists.
    pub fn apply(&self, obj: Object) -> Result<()> {
        if obj.kind.is_empty() {
            bail!("manifest is missing `kind`");
        }
        if obj.metadata.name.is_empty() {
            bail!("manifest is missing `metadata.name`");
        }
        let plural = Self::plural(&obj.kind)?;
        // Create via the namespaced route so the namespace is authoritative from the URL
        // (works for cluster admins AND namespace-scoped tenant tokens).
        let ns = &obj.metadata.namespace;
        match self
            .agent
            .post(&format!("{}/api/v1/{plural}/{ns}", self.base))
            .send_json(&obj)
        {
            Ok(_) => println!("{}/{} created", obj.kind, obj.metadata.name),
            Err(ureq::Error::Status(409, _)) => {
                self.agent
                    .put(&self.item_url(&plural, &obj.metadata.namespace, &obj.metadata.name))
                    .send_json(&obj)
                    .map_err(nice)?;
                println!("{}/{} configured", obj.kind, obj.metadata.name);
            }
            Err(e) => return Err(nice(e)),
        }
        Ok(())
    }

    pub fn delete(&self, kind: &str, name: &str, ns: &str) -> Result<()> {
        let plural = Self::plural(kind)?;
        self.agent
            .delete(&self.item_url(&plural, ns, name))
            .call()
            .map_err(nice)?;
        println!("{kind}/{name} deleted");
        Ok(())
    }

    /// GET an object, apply `edit`, PUT it — retrying on a version conflict, since
    /// controllers may update the object (a Node's ready/count, an App's status)
    /// between our read and write, especially under load.
    fn update_retry(&self, url: &str, edit: impl Fn(&mut Object)) -> Result<()> {
        for _ in 0..8 {
            let mut obj: Object = self.agent.get(url).call().map_err(nice)?.into_json()?;
            edit(&mut obj);
            match self.agent.put(url).send_json(&obj) {
                Ok(_) => return Ok(()),
                Err(ureq::Error::Status(409, _)) => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }
                Err(e) => return Err(nice(e)),
            }
        }
        bail!("{url} kept changing under concurrent updates; try again")
    }

    /// `scale <app> <replicas>` — patch an App's replica count.
    pub fn scale(&self, name: &str, replicas: u32, ns: &str) -> Result<()> {
        let url = self.item_url(&Self::plural("App")?, ns, name);
        self.update_retry(&url, |obj| {
            obj.spec["replicas"] = serde_json::json!(replicas)
        })?;
        println!("App/{name} scaled to {replicas}");
        Ok(())
    }

    /// Set a node's scheduling state: `unschedulable` (cordon) + `draining` (evict).
    pub fn cordon(&self, node: &str, unschedulable: bool, draining: bool) -> Result<()> {
        let url = self.item_url(&Self::plural("Node")?, "default", node);
        self.update_retry(&url, |obj| {
            obj.spec["unschedulable"] = serde_json::json!(unschedulable);
            obj.spec["draining"] = serde_json::json!(draining);
        })
    }

    /// `join-ticket --node <name>` — mint the one-time ticket that node needs to obtain
    /// its own certificate (see `fleet_server::jointicket`). Cluster-admin only; hand the
    /// printed ticket to `fleet bootstrap agent --join-ticket` on that node.
    pub fn mint_join_ticket(&self, node: &str, ttl_secs: Option<u64>) -> Result<()> {
        let resp: fleet_server::jointicket::MintResponse = self
            .agent
            .post(&format!("{}/api/v1/join-tickets", self.base))
            .send_json(serde_json::json!({ "node": node, "ttl_secs": ttl_secs }))
            .map_err(nice)?
            .into_json()
            .context("parsing the join-ticket response")?;
        println!("join ticket for {}:", resp.node);
        println!("  {}", resp.ticket);
        println!(
            "  expires {}s from now — join with:",
            resp.expires_at.saturating_sub(now_secs())
        );
        println!(
            "  sudo fleet bootstrap agent --server <url> --token <node-token> \\\n       --node {} --join-ticket {}",
            resp.node, resp.ticket
        );
        Ok(())
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Pretty-print a JSON value indented two spaces (for `describe`).
fn indent(v: &serde_json::Value) -> String {
    serde_json::to_string_pretty(v)
        .unwrap_or_default()
        .lines()
        .map(|l| format!("  {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Turn a single-document manifest (YAML or JSON) into an Object.
pub fn parse_manifest(text: &str) -> Result<Object> {
    serde_norway::from_str(text).context("parsing manifest (expected YAML or JSON)")
}

/// Parse a manifest that may contain several `---`-separated documents into a list of
/// Objects (empty/comment-only documents are skipped).
pub fn parse_manifests(text: &str) -> Result<Vec<Object>> {
    use serde::Deserialize;
    let mut objs = Vec::new();
    for doc in serde_norway::Deserializer::from_str(text) {
        let obj = Object::deserialize(doc).context("parsing manifest document")?;
        if !obj.kind.is_empty() || !obj.metadata.name.is_empty() {
            objs.push(obj);
        }
    }
    Ok(objs)
}

/// Surface the apiserver's JSON error body instead of a bare status code.
fn nice(e: ureq::Error) -> anyhow::Error {
    match e {
        ureq::Error::Status(code, resp) => {
            let msg = resp
                .into_json::<serde_json::Value>()
                .ok()
                .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(String::from))
                .unwrap_or_else(|| format!("HTTP {code}"));
            anyhow::anyhow!("{msg}")
        }
        e => anyhow::anyhow!("request failed: {e}"),
    }
}

fn print_table(kind: &str, items: &[Object]) {
    print!("{}", render_table(kind, items));
}

/// Render `get replicas` — one row per placed replica (pure, testable).
///
/// Flattens each App's `status.placement` (replica -> node). That map is the source of
/// truth the scheduler writes and the apiserver reads to proxy `logs`/`exec`, so a row
/// here is exactly where that replica runs. Rows are sorted by (app, replica) so an App's
/// replicas stay together and the order is stable.
pub fn render_replicas(apps: &[Object]) -> String {
    use std::fmt::Write as _;
    // (app, replica, node, image) — app first so sorting groups an App's replicas together.
    let mut rows: Vec<(String, String, String, String)> = Vec::new();
    for a in apps {
        let image = a
            .spec
            .get("image")
            .and_then(|v| v.as_str())
            .unwrap_or("-")
            .to_string();
        if let Some(placement) = a.status.get("placement").and_then(|v| v.as_object()) {
            for (replica, node) in placement {
                rows.push((
                    a.metadata.name.clone(),
                    replica.clone(),
                    node.as_str().unwrap_or("-").to_string(),
                    image.clone(),
                ));
            }
        }
    }
    let mut out = String::new();
    if rows.is_empty() {
        let _ = writeln!(out, "No replicas found.");
        return out;
    }
    rows.sort();
    let _ = writeln!(out, "{:<24} {:<16} {:<20} IMAGE", "REPLICA", "APP", "NODE");
    for (app, replica, node, image) in rows {
        let _ = writeln!(out, "{replica:<24} {app:<16} {node:<20} {image}");
    }
    out
}

/// Render the `get` table for a kind (pure — testable).
pub fn render_table(kind: &str, items: &[Object]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    if items.is_empty() {
        let _ = writeln!(out, "No {kind} found.");
        return out;
    }
    match kind {
        "App" => {
            let _ = writeln!(out, "{:<20} {:<8} {:<28} AGE", "NAME", "READY", "IMAGE");
            for o in items {
                let want = o.spec.get("replicas").and_then(|v| v.as_u64()).unwrap_or(1);
                let ready = o
                    .status
                    .get("readyReplicas")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let image = o.spec.get("image").and_then(|v| v.as_str()).unwrap_or("-");
                let _ = writeln!(
                    out,
                    "{:<20} {:<8} {:<28} {}",
                    o.metadata.name,
                    format!("{ready}/{want}"),
                    image,
                    age(o)
                );
            }
        }
        "ResourceDefinition" => {
            let _ = writeln!(out, "{:<20} {:<16} {:<18} AGE", "NAME", "KIND", "PLURAL");
            for o in items {
                let g = |k: &str| o.spec.get(k).and_then(|v| v.as_str()).unwrap_or("-");
                let _ = writeln!(
                    out,
                    "{:<20} {:<16} {:<18} {}",
                    o.metadata.name,
                    g("kind"),
                    g("plural"),
                    age(o)
                );
            }
        }
        "Namespace" => {
            let _ = writeln!(out, "{:<24} AGE", "NAME");
            for o in items {
                let _ = writeln!(out, "{:<24} {}", o.metadata.name, age(o));
            }
        }
        "Ingress" => {
            let _ = writeln!(out, "{:<18} {:<8} {:<14} AGE", "NAME", "PORT", "SERVICE");
            for o in items {
                let port = o.spec.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
                let svc = o
                    .spec
                    .get("service")
                    .and_then(|v| v.as_str())
                    .unwrap_or("-");
                let _ = writeln!(
                    out,
                    "{:<18} {:<8} {:<14} {}",
                    o.metadata.name,
                    port,
                    svc,
                    age(o)
                );
            }
        }
        "NetworkPolicy" => {
            let _ = writeln!(
                out,
                "{:<18} {:<12} {:<24} AGE",
                "NAME", "TARGET", "ALLOW-FROM"
            );
            for o in items {
                let target = o.spec.get("target").and_then(|v| v.as_str()).unwrap_or("-");
                let allow = o
                    .spec
                    .get("allow_from")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "(deny all)".into());
                let _ = writeln!(
                    out,
                    "{:<18} {:<12} {:<24} {}",
                    o.metadata.name,
                    target,
                    allow,
                    age(o)
                );
            }
        }
        "Service" => {
            let _ = writeln!(out, "{:<18} {:<10} {:<6} ENDPOINTS", "NAME", "APP", "PORTS");
            for o in items {
                let app = o.spec.get("app").and_then(|v| v.as_str()).unwrap_or("-");
                let ports = o
                    .spec
                    .get("ports")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|p| p.as_u64())
                            .map(|p| p.to_string())
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default();
                let n = o
                    .status
                    .get("endpoints")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0);
                let _ = writeln!(
                    out,
                    "{:<18} {:<10} {:<6} {}",
                    o.metadata.name, app, ports, n
                );
            }
        }
        "Network" => {
            let _ = writeln!(out, "{:<20} {:<20} AGE", "NAME", "CIDR");
            for o in items {
                let cidr = o.status.get("cidr").and_then(|v| v.as_str()).unwrap_or("-");
                let _ = writeln!(out, "{:<20} {:<20} {}", o.metadata.name, cidr, age(o));
            }
        }
        "Event" => {
            let _ = writeln!(
                out,
                "{:<6} {:<16} {:<18} MESSAGE",
                "AGE", "REASON", "OBJECT"
            );
            // oldest first so the newest is at the bottom (like a log)
            let mut evs: Vec<&Object> = items.iter().collect();
            evs.sort_by_key(|o| o.metadata.creation_timestamp.clone());
            for o in evs {
                let obj = o
                    .spec
                    .get("involvedObject")
                    .map(|i| {
                        format!(
                            "{}/{}",
                            i.get("kind").and_then(|v| v.as_str()).unwrap_or("?"),
                            i.get("name").and_then(|v| v.as_str()).unwrap_or("?")
                        )
                    })
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "{:<6} {:<16} {:<18} {}",
                    age(o),
                    o.spec.get("reason").and_then(|v| v.as_str()).unwrap_or("-"),
                    obj,
                    o.spec.get("message").and_then(|v| v.as_str()).unwrap_or("")
                );
            }
        }
        "Node" => {
            let _ = writeln!(
                out,
                "{:<20} {:<10} {:<14} {:<10} {:<9} AGE",
                "NAME", "READY", "SCHEDULABLE", "SANDBOXES", "VERSION"
            );
            for o in items {
                let ready = o
                    .status
                    .get("ready")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let n = o
                    .status
                    .get("sandbox_count")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let sched = if o
                    .spec
                    .get("draining")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    "Draining"
                } else if o
                    .spec
                    .get("unschedulable")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    "Cordoned"
                } else {
                    "Schedulable"
                };
                // An agent that predates version reporting shows "-" rather than a
                // wrong/blank guess.
                let ver = o
                    .status
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("-");
                let _ = writeln!(
                    out,
                    "{:<20} {:<10} {:<14} {:<10} {:<9} {}",
                    o.metadata.name,
                    if ready { "Ready" } else { "NotReady" },
                    sched,
                    n,
                    ver,
                    age(o)
                );
            }
        }
        "Volume" => {
            let _ = writeln!(
                out,
                "{:<24} {:<12} {:<10} {:<10} AGE",
                "NAME", "NAMESPACE", "PHASE", "APP"
            );
            for o in items {
                let phase = o
                    .status
                    .get("phase")
                    .and_then(|v| v.as_str())
                    .unwrap_or("-");
                let app = o.spec.get("app").and_then(|v| v.as_str()).unwrap_or("-");
                let _ = writeln!(
                    out,
                    "{:<24} {:<12} {:<10} {:<10} {}",
                    o.metadata.name,
                    o.metadata.namespace,
                    phase,
                    app,
                    age(o)
                );
            }
        }
        _ => {
            let _ = writeln!(out, "{:<24} {:<16} AGE", "NAME", "NAMESPACE");
            for o in items {
                let _ = writeln!(
                    out,
                    "{:<24} {:<16} {}",
                    o.metadata.name,
                    o.metadata.namespace,
                    age(o)
                );
            }
        }
    }
    out
}

/// Human age from the creation_timestamp (unix seconds).
fn age(o: &Object) -> String {
    let created: u64 = o
        .metadata
        .creation_timestamp
        .as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if created == 0 {
        return "-".into();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(created);
    let s = now.saturating_sub(created);
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m", s / 60)
    } else if s < 86400 {
        format!("{}h", s / 3600)
    } else {
        format!("{}d", s / 86400)
    }
}

/// Bytes as a human "128 Gi". The API keeps exact bytes (the scheduler bin-packs on them);
/// this is only for reading.
fn gib(bytes: u64) -> String {
    const GI: f64 = (1u64 << 30) as f64;
    let g = bytes as f64 / GI;
    if g >= 10.0 {
        format!("{g:.0} Gi")
    } else {
        format!("{g:.1} Gi")
    }
}

/// "3s ago" / "12m ago" / "2h ago" — seconds are noise past a minute.
fn ago(secs: u64) -> String {
    match secs {
        s if s < 90 => format!("{s}s ago"),
        s if s < 5400 => format!("{}m ago", s / 60),
        s => format!("{}h ago", s / 3600),
    }
}

/// Render a Node's status for a human: what the machine is, what it can do, and how to
/// reach it — instead of the raw JSON an operator has to decode.
fn print_node_status(st: &serde_json::Value) {
    let s = |k: &str| st.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let n = |k: &str| st.get(k).and_then(|v| v.as_u64());
    let list = |k: &str| -> Vec<String> {
        st.get(k)
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };

    let ready = st.get("ready").and_then(|v| v.as_bool()).unwrap_or(false);
    let schedulable = !st
        .get("unschedulable")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    println!(
        "Ready:      {}    Schedulable: {}    Sandboxes: {}",
        if ready { "True" } else { "False" },
        if schedulable { "True" } else { "False" },
        n("sandbox_count").unwrap_or(0)
    );

    println!("\nHardware:");
    let (model, chip) = (s("model"), s("chip"));
    if !model.is_empty() {
        println!(
            "  Model:      {model}{}",
            if chip.is_empty() {
                String::new()
            } else {
                format!("  ({chip})")
            }
        );
    }
    if let Some(c) = st.get("cpu_cores").and_then(|v| v.as_f64()) {
        let (p, e) = (
            n("cpu_perf_cores").unwrap_or(0),
            n("cpu_eff_cores").unwrap_or(0),
        );
        let split = if p + e > 0 {
            format!("  ({p} performance + {e} efficiency)")
        } else {
            String::new()
        };
        println!("  CPU:        {c:.0} cores{split}");
    }
    if let Some(g) = n("gpu_cores") {
        println!("  GPU:        {g} cores");
    }
    if let Some(m) = n("memory_bytes") {
        println!("  Memory:     {}", gib(m));
    }

    let accel = list("accelerators");
    if !accel.is_empty() {
        println!("\nAccelerators:");
        for a in &accel {
            let what = match a.as_str() {
                "neural-engine" => "Apple Neural Engine",
                "prores" => "ProRes encode/decode",
                "video-encode" => "H.264 / HEVC",
                "video-decode" => "H.264 / HEVC",
                "jpeg" => "hardware JPEG",
                "secure-enclave" => "SEP",
                _ => "",
            };
            println!("  {a:<16} {what}");
        }
    }

    let (osv, build, kern) = (s("os_version"), s("os_build"), s("kernel_version"));
    if !osv.is_empty() {
        let mut line = format!("  macOS {osv}");
        if !build.is_empty() {
            line.push_str(&format!("  (build {build})"));
        }
        if !kern.is_empty() {
            line.push_str(&format!("  ·  Darwin {kern}"));
        }
        let arch = s("arch");
        if !arch.is_empty() {
            line.push_str(&format!("  ·  {arch}"));
        }
        println!("\nOS:\n{line}");
    }

    println!("\nNetwork:");
    println!("  Address:    {}", s("address"));
    let subnet = s("subnet");
    if !subnet.is_empty() {
        println!("  Subnet:     {subnet}");
    }
    let links = list("links");
    if !links.is_empty() {
        println!("  Links:      {}", links.join(", "));
    }
    // The live heartbeat, computed by the control plane from its in-memory feed (heartbeats
    // never reach the durable store). Absent if this node has never checked in.
    match n("heartbeat_age_secs") {
        Some(age) => println!("\nHeartbeat:  {}", ago(age)),
        None => println!("\nHeartbeat:  (never seen by the control plane)"),
    }
    // `status.heartbeat` is NOT a heartbeat — it's when the agent registered (the
    // scheduler keeps it as a fallback for the registration→first-heartbeat gap). Label it
    // for what it is; calling it a heartbeat made healthy nodes look minutes stale.
    if let Some(reg) = n("heartbeat") {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(reg);
        println!("Registered: {}", ago(now.saturating_sub(reg)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_yaml_and_json_manifests() {
        let y = parse_manifest("kind: App\nmetadata:\n  name: web\nspec:\n  image: x:1\n").unwrap();
        assert_eq!(y.kind, "App");
        assert_eq!(y.metadata.name, "web");
        assert_eq!(y.spec["image"], "x:1");

        let j =
            parse_manifest(r#"{"kind":"App","metadata":{"name":"api"},"spec":{"image":"a:1"}}"#)
                .unwrap();
        assert_eq!(j.metadata.name, "api");
    }

    fn obj(kind: &str, name: &str, spec: serde_json::Value, status: serde_json::Value) -> Object {
        let mut o = Object::new(kind, name);
        o.spec = spec;
        o.status = status;
        o
    }

    #[test]
    fn renders_replicas_across_apps_grouped_and_sorted() {
        let mut web = Object::new("App", "web");
        web.spec = serde_json::json!({ "image": "web:2" });
        web.status = serde_json::json!({
            "placement": { "web-1": "node-b", "web-0": "node-a" }
        });
        let mut api = Object::new("App", "api");
        api.spec = serde_json::json!({ "image": "api:1" });
        api.status = serde_json::json!({ "placement": { "api-0": "node-a" } });

        let out = render_replicas(&[web, api]);
        // Header + one row per replica.
        assert!(out.contains("REPLICA") && out.contains("NODE"));
        assert!(out.contains("web-0") && out.contains("node-a"));
        assert!(out.contains("web-1") && out.contains("node-b"));
        assert!(out.contains("api-0"));
        // Sorted by (app, replica): api before web, and web-0 before web-1.
        let pos = |s: &str| out.find(s).unwrap();
        assert!(pos("api-0") < pos("web-0"), "apps grouped/sorted");
        assert!(
            pos("web-0") < pos("web-1"),
            "replicas ordered within an app"
        );
        // The image rides along as context.
        assert!(out.contains("web:2") && out.contains("api:1"));

        // An App with no placement yet contributes no rows.
        let pending = Object::new("App", "pending");
        assert!(render_replicas(&[pending]).contains("No replicas found"));
    }

    #[test]
    fn renders_app_table() {
        let app = obj(
            "App",
            "web",
            serde_json::json!({"image":"web:1","replicas":3}),
            serde_json::json!({"readyReplicas":2}),
        );
        let out = render_table("App", &[app]);
        assert!(out.contains("NAME") && out.contains("READY") && out.contains("IMAGE"));
        assert!(out.contains("web") && out.contains("2/3") && out.contains("web:1"));
    }

    #[test]
    fn renders_node_ingress_and_empty() {
        assert!(render_table("App", &[]).contains("No App found"));
        let node = obj(
            "Node",
            "node-a",
            serde_json::json!({"unschedulable":true}),
            serde_json::json!({"ready":true,"sandbox_count":5}),
        );
        let out = render_table("Node", &[node]);
        assert!(
            out.contains("node-a")
                && out.contains("Ready")
                && out.contains("Cordoned")
                && out.contains('5')
        );
        let drain = obj(
            "Node",
            "node-b",
            serde_json::json!({"draining":true}),
            serde_json::json!({"ready":true}),
        );
        assert!(render_table("Node", &[drain]).contains("Draining"));
        let ing = obj(
            "Ingress",
            "in",
            serde_json::json!({"port":9090,"service":"web"}),
            serde_json::Value::Null,
        );
        let out = render_table("Ingress", &[ing]);
        assert!(out.contains("9090") && out.contains("web"));
    }

    #[test]
    fn renders_policy_service_and_unknown_kind() {
        let np = obj(
            "NetworkPolicy",
            "lock",
            serde_json::json!({"target":"db","allow_from":["api"]}),
            serde_json::Value::Null,
        );
        let out = render_table("NetworkPolicy", &[np]);
        assert!(out.contains("db") && out.contains("api"));
        let deny = obj(
            "NetworkPolicy",
            "shut",
            serde_json::json!({"target":"db"}),
            serde_json::Value::Null,
        );
        assert!(render_table("NetworkPolicy", &[deny]).contains("deny all"));
        let svc = obj(
            "Service",
            "web",
            serde_json::json!({"app":"web","ports":[8080]}),
            serde_json::json!({"endpoints":[{"address":"x"}]}),
        );
        let out = render_table("Service", &[svc]);
        assert!(out.contains("web") && out.contains("8080"));
        // an unknown kind falls back to the generic NAME/NAMESPACE table
        assert!(render_table("Widget", &[Object::new("Widget", "w1")]).contains("w1"));
    }

    #[test]
    fn age_formats_by_magnitude() {
        let mut o = Object::new("App", "x");
        assert_eq!(age(&o), "-", "no timestamp");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        o.metadata.creation_timestamp = Some((now - 30).to_string());
        assert!(age(&o).ends_with('s'));
        o.metadata.creation_timestamp = Some((now - 2 * 3600).to_string());
        assert!(age(&o).ends_with('h'));
        o.metadata.creation_timestamp = Some((now - 3 * 86400).to_string());
        assert!(age(&o).ends_with('d'));
    }
}
