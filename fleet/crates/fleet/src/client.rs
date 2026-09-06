// SPDX-License-Identifier: MIT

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

/// A recipient the control plane says a new Secret should be wrapped for.
#[derive(serde::Deserialize)]
pub struct RecipientKey {
    pub id: String,
    pub public_key: String,
}

/// Check the recipient set the control plane handed us, **independently**.
///
/// The control plane decides who a Secret is wrapped for, so a buggy or hostile one could
/// return node keys only — the Secret would be created, look healthy, and be unrecoverable
/// the moment those nodes are gone. That is found out during a recovery, which is the worst
/// possible time to find it out.
///
/// Trustees are PUBLIC objects, so a client can check for itself: every enrolled trustee
/// must appear, carrying exactly the key it published. A substituted key is worse than a
/// missing one — it means something offered a key of its own — so both are refused rather
/// than warned about.
///
/// The check runs in BOTH directions, and the second one is what limits a hostile control
/// plane. Nothing about this client's own knowledge stops the control plane naming an extra
/// recipient and getting a wrap for a key it holds — the client wraps for whatever it is
/// handed, and that is a silent, complete read of every Secret created afterwards. So every
/// recipient must also resolve to a PUBLIC object carrying that exact key: a `node:` to that
/// Node's published `secrets_key`, a `trustee:` to that Trustee's `public_key`.
///
/// Be precise about what that buys, because both lists come from the control plane too. A
/// CP willing to fabricate a response rather than write an object is not stopped: it can
/// serve a `Node` that does not exist. What it cannot do is tell this request apart from an
/// operator running `fleet get nodes` — they are the same GET — so lying consistently puts
/// the fake key where anyone auditing will see it, and lying selectively is a guess. That
/// is detection pressure, not enforcement.
///
/// What it does stop outright: a control-plane BUG that names a stale or wrong key, and
/// anyone who is not the control plane. See `fleet/docs/secrets.md`.
pub fn verify_recipients(
    recipients: &[RecipientKey],
    enrolled: &[Object],
    nodes: &[Object],
) -> Result<()> {
    for t in enrolled {
        let Ok(spec) = serde_json::from_value::<fleet_api::kinds::TrusteeSpec>(t.spec.clone())
        else {
            continue;
        };
        let id = fleet_api::kinds::trustee_id(&t.metadata.name);
        match recipients.iter().find(|r| r.id == id) {
            Some(r) if r.public_key == spec.public_key => {}
            Some(_) => bail!(
                "the control plane offered a DIFFERENT key for {id} than that trustee \
                 published — refusing to seal. Something is substituting recipient keys."
            ),
            None => bail!(
                "the control plane left trustee {id} out of the recipient set — the Secret \
                 would be created with no recovery path, and you would find that out during \
                 a recovery. Refusing to seal.\n\
                 If you enrolled it moments ago, retry; otherwise investigate."
            ),
        }
    }

    // The converse: no recipient may be one the cluster never published.
    for r in recipients {
        let published = if let Some(n) = r.id.strip_prefix("node:") {
            nodes
                .iter()
                .find(|o| o.metadata.name == n)
                .and_then(|o| o.status.get("secrets_key"))
                .and_then(|v| v.as_str())
                .map(String::from)
        } else if let Some(t) = r.id.strip_prefix("trustee:") {
            enrolled
                .iter()
                .find(|o| o.metadata.name == t)
                .and_then(|o| {
                    serde_json::from_value::<fleet_api::kinds::TrusteeSpec>(o.spec.clone()).ok()
                })
                .map(|s| s.public_key)
        } else {
            bail!(
                "the control plane named recipient {} — not a node: or trustee:, so nothing \
                 in the cluster can be checked against it. Refusing to seal.",
                r.id
            )
        };
        match published {
            Some(k) if k == r.public_key => {}
            Some(_) => bail!(
                "the control plane offered a key for {} that does not match the one {} \
                 published — refusing to seal. Something is substituting recipient keys.",
                r.id,
                r.id
            ),
            None => bail!(
                "the control plane named recipient {}, which publishes no secrets key of \
                 its own — so the Secret would be wrapped for a party the cluster never \
                 announced. Refusing to seal.",
                r.id
            ),
        }
    }
    Ok(())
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

    /// `rollout promote|pause <app>` — move the canary gate on the live object.
    ///
    /// 100 opens it (the roll advances to every replica); 0 holds the roll where it is.
    /// A percentage in between is a manifest decision, not a CLI one — that is the App's
    /// declared policy, and this is the operator overriding it for one rollout.
    pub fn set_canary(&self, name: &str, percent: u32, ns: &str) -> Result<()> {
        let url = self.item_url(&Self::plural("App")?, ns, name);
        self.update_retry(&url, |obj| obj.spec["canary"] = serde_json::json!(percent))?;
        match percent {
            0 => println!("App/{name} rollout paused (canary: 0 — no replica is recreated)"),
            100 => println!("App/{name} rollout promoted (canary: 100 — rolling every replica)"),
            p => println!("App/{name} canary set to {p}%"),
        }
        Ok(())
    }

    /// `rollout status <app>` — how far the roll has got, and what is holding the rest.
    pub fn rollout_status(&self, name: &str, ns: &str) -> Result<()> {
        let url = self.item_url(&Self::plural("App")?, ns, name);
        let obj: Object = self.agent.get(&url).call().map_err(nice)?.into_json()?;
        let spec: fleet_api::kinds::AppSpec =
            serde_json::from_value(obj.spec.clone()).context("parsing the App spec")?;
        let status: fleet_api::kinds::AppStatus =
            serde_json::from_value(obj.status.clone()).unwrap_or_default();
        let (want, updated) = (spec.replicas, status.updated_replicas);
        println!(
            "App/{name}  {updated}/{want} replicas on the current spec, {} ready",
            status.ready_replicas
        );
        if let Some(pct) = spec.canary {
            let limit = spec.canary_limit();
            println!("  canary {pct}% — the roll stops at {limit} of {want} replica(s)");
        }
        if let Some(s) = spec.max_surge.filter(|s| *s > 0) {
            let extra = status.scheduled_replicas.saturating_sub(want);
            println!("  max_surge {s} — {extra} extra replica(s) placed right now");
        }
        if !status.rolling.is_empty() {
            println!("  recreating now: {}", status.rolling.join(", "));
        } else if updated >= want {
            println!("  complete");
        } else if spec.canary_holds() && updated >= spec.canary_limit() {
            println!("  held at the canary — `fleet rollout promote {name}` to continue");
        } else {
            // Nothing authorized and nothing to authorize: either the budget is spent
            // waiting on a replica to come back, or the nodes have yet to report.
            println!("  waiting (no replica may go down without breaking the budget)");
        }
        Ok(())
    }

    /// Set a node's scheduling state: `unschedulable` (cordon) + `draining` (evict).
    /// Secrets that would be left with NO live holder if `node` were drained, as
    /// `(namespace, name)`. Computed from what the API already exposes — a Secret's
    /// holder set is in its status, and holders are node names, not secret material.
    pub fn secrets_losing_last_holder(&self, node: &str) -> anyhow::Result<Vec<(String, String)>> {
        let list: fleet_api::List = self
            .agent
            .get(&format!("{}/api/v1/secrets", self.base))
            .call()
            .map_err(nice)?
            .into_json()?;
        let nodes: fleet_api::List = self
            .agent
            .get(&format!("{}/api/v1/nodes", self.base))
            .call()
            .map_err(nice)?
            .into_json()?;
        let live: Vec<&str> = nodes
            .items
            .iter()
            .filter(|n| {
                n.status
                    .get("ready")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            })
            .map(|n| n.metadata.name.as_str())
            .collect();
        Ok(list
            .items
            .iter()
            .filter(|s| {
                let holders: Vec<String> = s
                    .status
                    .get("holders")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let remaining = holders
                    .iter()
                    .filter_map(|h| h.strip_prefix("node:"))
                    .filter(|h| *h != node && live.contains(h))
                    .count();
                !holders.is_empty() && remaining == 0
            })
            .map(|s| (s.metadata.namespace.clone(), s.metadata.name.clone()))
            .collect())
    }

    /// Download a cluster snapshot. Cluster-admin only.
    pub fn snapshot(&self, out: &std::path::Path) -> anyhow::Result<()> {
        let snap: fleet_server::Snapshot = self
            .agent
            .get(&format!("{}/api/v1/snapshot", self.base))
            .call()
            .map_err(nice)?
            .into_json()?;
        let n = snap.objects.len();
        let secrets = snap.objects.iter().filter(|o| o.kind == "Secret").count();
        std::fs::write(out, serde_json::to_vec_pretty(&snap)?)?;
        // 0600: it carries every namespace's objects, and Secrets in their sealed form.
        // Inert without a node or trustee key, but not a file to leave world-readable.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o600))?;
        println!(
            "wrote {} ({n} objects, {secrets} secret(s)) at rv {}",
            out.display(),
            snap.resource_version
        );
        println!("\nThis is CLUSTER RESOURCES ONLY. It does NOT contain:");
        println!("  * node-local volume DATA — that lives on each node's disk");
        println!("  * /var/lib/fleet (the CA, its key, the tokens) — back that up separately,");
        println!("    or restored node certificates will not validate and nothing can join");
        println!("\nSecrets are here in sealed form. Restoring them onto NEW nodes needs a");
        println!("trustee device; without one, only nodes that still hold a wrap can decrypt.");
        Ok(())
    }

    /// Replay a snapshot into a cluster. Objects go through normal admission, so a
    /// malformed snapshot cannot write anything an operator could not.
    ///
    /// **Trustees are skipped unless `with_trustees`.** Restore is additive, so replaying
    /// a snapshot into a LIVE cluster would add its trustees to yours — and every Secret
    /// created afterwards is wrapped for every trustee. A snapshot from someone else would
    /// therefore hand its author permanent access to your future secrets, silently. That is
    /// too sharp an edge to leave on by default: enrolling a recovery device should be a
    /// deliberate act (`fleet trustee enroll`), not a side effect of restoring a file.
    ///
    /// Restoring your OWN snapshot into a rebuilt cluster is exactly when you do want them,
    /// which is what the flag is for.
    pub fn restore(
        &self,
        file: &std::path::Path,
        dry_run: bool,
        with_trustees: bool,
        migrate: bool,
    ) -> anyhow::Result<()> {
        let snap: fleet_server::Snapshot = serde_json::from_slice(&std::fs::read(file)?)?;
        if snap.version != fleet_server::SNAPSHOT_VERSION {
            anyhow::bail!(
                "snapshot format v{} but this build understands v{}",
                snap.version,
                fleet_server::SNAPSHOT_VERSION
            );
        }
        // Namespaces first: everything else lands inside one, and creating an App in a
        // namespace that doesn't exist yet would fail for a reason that has nothing to do
        // with the App. ResourceDefinitions come next, because a custom resource is not
        // routable — here or on the server — until its kind is registered.
        let mut objects = snap.objects;
        objects.sort_by_key(|o| match o.kind.as_str() {
            "Namespace" => 0,
            "ResourceDefinition" => 1,
            "Node" => 2,
            "Trustee" => 3,
            _ => 4,
        });
        let trustees = objects.iter().filter(|o| o.kind == "Trustee").count();
        if trustees > 0 && !with_trustees {
            eprintln!(
                "NOTE: skipping {trustees} Trustee(s) in this snapshot. A trustee can decrypt \n\
                 every Secret in the cluster, and every Secret created after a restore is \n\
                 wrapped for every trustee — so restoring one from a file you did not produce \n\
                 would grant its author access to your future secrets.\n\
                 Pass --with-trustees if this is your own snapshot and you intend to restore them.\n"
            );
        }
        let nodes = objects.iter().filter(|o| o.kind == "Node").count();
        if migrate && nodes > 0 {
            println!("migration mode: skipping {nodes} Node object(s) — this cluster has its own");
        }
        // Two different reasons to not restore something, kept apart: one is this command
        // choosing not to (a Trustee, or a Node in migration mode), the other is the object
        // already being there. Reporting them as one number would tell an operator their
        // Nodes were "already present" in a cluster that had never seen them.
        let (mut ok, mut present, mut withheld, mut failed) = (0usize, 0usize, 0usize, 0usize);
        for mut o in objects {
            if o.kind == "Trustee" && !with_trustees {
                withheld += 1;
                continue;
            }
            if o.kind == "Node" && migrate {
                withheld += 1;
                continue;
            }
            if dry_run {
                println!("would restore {}/{}", o.kind, o.metadata.name);
                ok += 1;
                continue;
            }
            // The resourceVersion belongs to the OLD cluster's Raft log; carrying it over
            // would either collide or imply a history this cluster never had.
            o.metadata.resource_version = 0;
            let ns = if o.metadata.namespace.is_empty() {
                "default".to_string()
            } else {
                o.metadata.namespace.clone()
            };
            // A custom kind is unknown to this client until its ResourceDefinition has
            // been restored *and* the server's (leader-gated) controller has registered
            // the route — neither of which had happened when `Client::new` synced the
            // registry against a still-empty cluster. Re-sync before giving up, or every
            // custom resource in the snapshot is dropped.
            //
            // This is a FAILURE, never a skip. Counting it as "skipped" is what let a
            // restore drop every custom resource in the cluster and still exit 0, telling
            // the operator their data was recovered.
            let plural = match fleet_api::resolve(&o.kind).or_else(|| {
                self.await_kind(&o.kind)
                    .then(|| fleet_api::resolve(&o.kind))?
            }) {
                Some(k) => k.plural,
                None => {
                    eprintln!(
                        "cannot restore {}/{}: this cluster does not serve the kind {:?}. \
                         If it is a custom kind, its ResourceDefinition is missing from the \
                         snapshot or failed to register.",
                        o.kind, o.metadata.name, o.kind
                    );
                    failed += 1;
                    continue;
                }
            };
            match self
                .agent
                .post(&format!("{}/api/v1/{plural}/{ns}", self.base))
                .send_json(serde_json::to_value(&o)?)
            {
                Ok(_) => ok += 1,
                Err(e) => {
                    // An object that already exists is not a failure: restore is meant to
                    // be re-runnable after a partial one.
                    let msg = format!("{e}");
                    if msg.contains("409") {
                        present += 1;
                    } else {
                        eprintln!("restoring {}/{}: {msg}", o.kind, o.metadata.name);
                        failed += 1;
                    }
                }
            }
        }
        println!(
            "restored {ok}, {present} already present, {withheld} not restored by request, \
             failed {failed}"
        );
        if failed > 0 {
            anyhow::bail!("{failed} object(s) could not be restored");
        }
        Ok(())
    }

    /// Enroll this device as a trustee. Sends only the PUBLIC key; the control plane drives
    /// the re-wrap of every existing Secret by asking a current holder.
    pub fn enroll_trustee(
        &self,
        name: &str,
        public_key: &[u8],
        description: Option<&str>,
    ) -> anyhow::Result<()> {
        let mut body = serde_json::json!({
            "public_key": fleet_api::envelope::b64(public_key),
        });
        if let Some(d) = description {
            body["description"] = serde_json::json!(d);
        }
        let reply: serde_json::Value = self
            .agent
            .post(&format!("{}/api/v1/trustees/{name}/enroll", self.base))
            .send_json(body)
            .map_err(nice)?
            .into_json()?;
        let n = reply
            .get("secrets_rewrapped")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        println!("trustee/{name} enrolled; {n} secret(s) re-wrapped for it");
        println!(
            "  its private key never left this machine's Secure Enclave — losing this \
             device loses that recovery path"
        );
        Ok(())
    }

    /// Re-wrap every Secret this device can open for the target cluster's nodes.
    ///
    /// **This is the recovery path a migration onto new hardware depends on.** Secrets
    /// migrate as objects — the sealed bytes and their wrap list travel in a snapshot — but
    /// the wraps address Enclave keys that belong to the *source* cluster's machines. On new
    /// hardware not one of them exists, so the holder controller finds no live holder to
    /// re-wrap from and stops (`holder.rs`): the ciphertext is intact and unopenable.
    ///
    /// A trustee is the only party that can break that deadlock, because it holds a wrap of
    /// its own and its private key is on *this* device rather than on a node that is gone.
    /// So the re-wrap has to run here, client-side: unwrap in this machine's Secure Enclave,
    /// wrap for each target node's published key, write the result back. The control plane
    /// relays ciphertext in both directions and learns nothing, exactly as it does for the
    /// node-to-node path.
    ///
    /// Two deliberate constraints:
    ///
    /// * The sealed form is read from `/api/v1/snapshot`, not from a `GET` — the normal read
    ///   path redacts a Secret's spec, so a `GET` returns no wraps to re-wrap from.
    /// * A target is only ever a `node:<name>` whose key was read from that Node's published
    ///   `status.secrets_key`. Wrapping for an arbitrary key would make this command the
    ///   decryption oracle that the agent's `/rewrap` endpoint refuses to be. The residual
    ///   risk is the same one `verify_recipients` documents: both the node list and its keys
    ///   come from the control plane, so a CP willing to fabricate a `Node` is not stopped by
    ///   a check that reads through it. See `fleet/docs/secrets.md`.
    pub fn reseed_secrets(
        &self,
        trustee: &str,
        key: &dyn fleet_agent::sekey::SecretsKey,
        holders: usize,
        dry_run: bool,
    ) -> anyhow::Result<()> {
        use fleet_api::envelope;
        let id = fleet_api::kinds::trustee_id(trustee);

        // Candidate targets: nodes that are ALIVE and publish a secrets key — the same bar
        // the holder controller applies (`holder.rs`), and it is load-bearing here rather
        // than tidiness.
        //
        // A `Node` object outlives the machine it describes: nothing reaps one, so a
        // snapshot restored *without* `--migrate` leaves the source cluster's nodes sitting
        // in the target, each still carrying the `secrets_key` of a machine that has been
        // decommissioned — possibly the very machines the migration was moving away from.
        // Wrapping for those would hand every Secret in the cluster to hardware that is
        // meant to have no access and still physically holds its Enclave key. Reseeding
        // runs in exactly the situation that produces such objects, so the filter matters.
        //
        // Liveness is read from `heartbeat_age_secs`, which the apiserver overlays from its
        // in-memory feed. That is the field to trust: `status.ready` is stored, so a
        // restored object can assert it, while a heartbeat cannot be replayed into being.
        let nodes: List = self
            .agent
            .get(&format!("{}/api/v1/nodes", self.base))
            .call()
            .map_err(nice)?
            .into_json()?;
        let alive = |n: &Object| {
            n.status
                .get("heartbeat_age_secs")
                .and_then(|v| v.as_u64())
                .is_some_and(|age| age < fleet_server::scheduler::LEASE_TIMEOUT_SECS)
        };
        let targets: Vec<(String, Vec<u8>)> = nodes
            .items
            .iter()
            .filter(|n| alive(n))
            .filter_map(|n| {
                let k = n.status.get("secrets_key")?.as_str()?;
                // Same length bar as `holder::node_secrets_key`: a key that is not an
                // uncompressed P-256 point cannot be wrapped for, and failing here keeps
                // one malformed node from aborting an otherwise fine secret.
                envelope::unb64_raw(k)
                    .filter(|raw| raw.len() == 65)
                    .map(|raw| (n.metadata.name.clone(), raw))
            })
            .take(holders)
            .collect();
        let stale = nodes.items.iter().filter(|n| !alive(n)).count();
        anyhow::ensure!(
            !targets.is_empty(),
            "no LIVE node in this cluster publishes a secrets key, so there is nothing to \
             safely re-wrap for ({stale} node object(s) are not sending heartbeats). Bring \
             the target cluster's agents up first."
        );
        if stale > 0 {
            println!(
                "  ignoring {stale} node object(s) with no current heartbeat — re-wrapping \
                 for a machine that is gone would hand it every Secret"
            );
        }

        // The sealed form, which a GET would have redacted.
        let snap: fleet_server::Snapshot = self
            .agent
            .get(&format!("{}/api/v1/snapshot", self.base))
            .call()
            .map_err(nice)?
            .into_json()?;

        let (mut done, mut already, mut unopenable, mut conflicted) =
            (0usize, 0usize, 0usize, 0usize);
        for obj in snap.objects.into_iter().filter(|o| o.kind == "Secret") {
            let mut spec: fleet_api::kinds::SecretSpec =
                match serde_json::from_value(obj.spec.clone()) {
                    Ok(s) => s,
                    Err(_) => continue,
                };
            let ns = &obj.metadata.namespace;
            let name = &obj.metadata.name;

            // Which targets this secret still needs. Every key of one secret shares a
            // holder set, so the first key answers for all of them.
            let missing: Vec<&(String, Vec<u8>)> = match spec.data.values().next() {
                Some(sealed) => {
                    let held = sealed.holders();
                    targets
                        .iter()
                        .filter(|(n, _)| !held.contains(&fleet_api::kinds::node_id(n).as_str()))
                        .collect()
                }
                None => continue,
            };
            if missing.is_empty() {
                already += 1;
                continue;
            }
            if dry_run {
                println!("would re-wrap {ns}/{name} for {} node(s)", missing.len());
                done += 1;
                continue;
            }

            // Unwrap every key first and commit only on full success: the holder set is
            // read from a single key, so a partial re-wrap would advertise a holder that
            // can open only some of them — a node delivered a secret it cannot fully read.
            let mut wraps: Vec<(String, Vec<envelope::Recipient>)> = Vec::new();
            let mut failed = false;
            for (k, sealed) in &spec.data {
                let Some(mine) = sealed.recipient(&id) else {
                    failed = true;
                    break;
                };
                let Some(eph) = envelope::unb64_raw(&mine.eph_pub) else {
                    failed = true;
                    break;
                };
                // The private half never leaves the Enclave; only the shared secret comes
                // back, and the data key exists only in this loop.
                let Ok(shared) = key.ecdh(&eph) else {
                    failed = true;
                    break;
                };
                let Ok(dek) = envelope::unwrap_dek(mine, &shared) else {
                    failed = true;
                    break;
                };
                let mut entries = Vec::new();
                for (node, pubk) in &missing {
                    match envelope::wrap_dek(&fleet_api::kinds::node_id(node), pubk, &dek) {
                        Ok(e) => entries.push(e),
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }
                if failed {
                    break;
                }
                wraps.push((k.clone(), entries));
            }
            if failed {
                // This device holds no usable wrap for it. Say so plainly: without another
                // trustee that does, the secret cannot be recovered onto these nodes.
                eprintln!("cannot re-wrap {ns}/{name}: this device holds no wrap it can open");
                unopenable += 1;
                continue;
            }

            for (k, entries) in wraps {
                if let Some(sealed) = spec.data.get_mut(&k) {
                    for e in entries {
                        sealed.put_recipient(e);
                    }
                }
            }
            let mut out = obj.clone();
            out.spec = serde_json::to_value(&spec)?;
            // Keep the snapshot's resourceVersion so this is a compare-and-set, NOT a
            // blind overwrite. The spec being written was read from a snapshot taken
            // earlier in this command, and the holder controller adds recipients
            // concurrently — writing with version 0 would silently drop any wrap it
            // established in between, leaving a node that had been given the secret unable
            // to decrypt it. A conflict means the object moved; reseeding is idempotent, so
            // the honest answer is to say so and let it be re-run.
            match self
                .agent
                .put(&format!("{}/api/v1/secrets/{ns}/{name}", self.base))
                .send_json(serde_json::to_value(&out)?)
            {
                Ok(_) => done += 1,
                Err(e) if format!("{e}").contains("409") => {
                    eprintln!(
                        "{ns}/{name} changed while reseeding; skipped rather than \
                         overwriting. Re-run to pick it up."
                    );
                    conflicted += 1;
                }
                Err(e) => return Err(nice(e)),
            }
        }

        println!(
            "re-wrapped {done} secret(s) for {} live node(s); {already} already reachable, \
             {unopenable} not openable by this device, {conflicted} changed mid-run",
            targets.len()
        );
        // Two different outcomes, kept apart: a conflict is transient and clears on a
        // re-run, while an unopenable secret means this device is not a recovery path for
        // it and re-running changes nothing.
        if conflicted > 0 {
            anyhow::bail!("{conflicted} secret(s) changed while reseeding — re-run to finish");
        }
        if unopenable > 0 {
            anyhow::bail!(
                "{unopenable} secret(s) could not be re-wrapped from this device — try \
                 another trustee; if none can, they are unrecoverable onto these nodes"
            );
        }
        Ok(())
    }

    /// Create a `Secret`: seal each value locally, wrap it for the recipients the control
    /// plane names, and upload. **The plaintext never leaves this process** — the control
    /// plane receives ciphertext plus per-recipient wrapped keys and can read neither.
    pub fn create_secret(
        &self,
        ns: &str,
        name: &str,
        values: Vec<(String, Vec<u8>)>,
    ) -> anyhow::Result<()> {
        use fleet_api::envelope;
        let reply: serde_json::Value = self
            .agent
            .get(&format!(
                "{}/api/v1/secrets/{ns}/{name}/recipients",
                self.base
            ))
            .call()
            .map_err(nice)?
            .into_json()?;
        let recipients: Vec<RecipientKey> =
            serde_json::from_value(reply.get("recipients").cloned().unwrap_or_default())?;
        if recipients.is_empty() {
            anyhow::bail!(
                "the control plane named no recipients; a Secret nobody can open is useless"
            );
        }

        let enrolled: fleet_api::List = self
            .agent
            .get(&format!("{}/api/v1/trustees", self.base))
            .call()
            .map_err(nice)?
            .into_json()?;
        // Nodes too: every recipient has to resolve to a key the cluster publishes, so a
        // recipient invented for this one request has nowhere to hide.
        let nodes: fleet_api::List = self
            .agent
            .get(&format!("{}/api/v1/nodes", self.base))
            .call()
            .map_err(nice)?
            .into_json()?;
        verify_recipients(&recipients, &enrolled.items, &nodes.items)?;

        let mut data = std::collections::BTreeMap::new();
        for (key, value) in values {
            let (mut sealed, dek) =
                envelope::seal(&value).map_err(|e| anyhow::anyhow!("sealing {key}: {e}"))?;
            for r in &recipients {
                let pk = envelope::unb64_raw(&r.public_key)
                    .ok_or_else(|| anyhow::anyhow!("recipient {} has a malformed key", r.id))?;
                sealed.put_recipient(
                    envelope::wrap_dek(&r.id, &pk, &dek)
                        .map_err(|e| anyhow::anyhow!("wrapping for {}: {e}", r.id))?,
                );
            }
            data.insert(key, sealed);
        }

        let mut obj = fleet_api::Object::new("Secret", name);
        obj.metadata.namespace = ns.to_string();
        obj.spec = serde_json::to_value(fleet_api::kinds::SecretSpec { data })?;
        self.agent
            .post(&format!("{}/api/v1/secrets/{ns}", self.base))
            .send_json(serde_json::to_value(&obj)?)
            .map_err(nice)?;
        println!(
            "secret/{name} created in {ns}, sealed for {} recipient(s)",
            recipients.len()
        );
        println!("  it can never be read back through the API — keep the values wherever you keep such things");
        Ok(())
    }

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

    fn trustee(name: &str, key: &str) -> Object {
        let mut o = Object::new("Trustee", name);
        o.spec = serde_json::json!({ "public_key": key });
        o
    }
    fn rk(id: &str, key: &str) -> RecipientKey {
        RecipientKey {
            id: id.into(),
            public_key: key.into(),
        }
    }

    fn node(name: &str, key: &str) -> Object {
        let mut o = Object::new("Node", name);
        o.status = serde_json::json!({ "secrets_key": key });
        o
    }

    /// A Secret sealed without its trustees is created, looks healthy, and is unrecoverable
    /// once the nodes are gone — found out during a recovery. The client verifies the
    /// recipient set against the trustee list itself, because that is the one part it can
    /// check without trusting whoever produced it.
    #[test]
    fn sealing_is_refused_if_the_recipient_set_omits_or_substitutes_a_trustee() {
        let enrolled = vec![trustee("laptop-a", "KEY-A"), trustee("laptop-b", "KEY-B")];
        let nodes = vec![node("n1", "NODEKEY")];

        // Every trustee present with its own key: fine.
        let good = vec![
            rk("node:n1", "NODEKEY"),
            rk("trustee:laptop-a", "KEY-A"),
            rk("trustee:laptop-b", "KEY-B"),
        ];
        assert!(verify_recipients(&good, &enrolled, &nodes).is_ok());

        // One trustee silently dropped -> no recovery path.
        let missing = vec![rk("node:n1", "NODEKEY"), rk("trustee:laptop-a", "KEY-A")];
        let e = verify_recipients(&missing, &enrolled, &nodes)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("laptop-b"),
            "should name the missing trustee: {e}"
        );
        assert!(e.contains("recovery"), "should say what is lost: {e}");

        // A key substituted for a trustee's -> someone is offering a key of their own.
        let swapped = vec![
            rk("trustee:laptop-a", "KEY-A"),
            rk("trustee:laptop-b", "ATTACKER-KEY"),
        ];
        let e = verify_recipients(&swapped, &enrolled, &nodes)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("DIFFERENT key"),
            "substitution must be called out: {e}"
        );

        // No trustees enrolled: nothing to verify, and creation must still work.
        assert!(verify_recipients(&[rk("node:n1", "NODEKEY")], &[], &nodes).is_ok());
    }

    /// Checking only that the ENROLLED trustees are present leaves the other direction
    /// open: the control plane appends one recipient of its own, the client wraps the data
    /// key for it because it wraps for whatever it is handed, and every Secret created
    /// afterwards is readable by whoever holds that key — with nothing in the API to show
    /// for it. Every recipient must resolve to a key the cluster actually publishes.
    #[test]
    fn sealing_is_refused_for_a_recipient_the_cluster_never_published() {
        let enrolled = vec![trustee("laptop-a", "KEY-A")];
        let nodes = vec![node("n1", "NODEKEY")];

        // An extra node-shaped recipient that is not a node.
        let ghost = vec![
            rk("node:n1", "NODEKEY"),
            rk("trustee:laptop-a", "KEY-A"),
            rk("node:ghost", "ATTACKER-KEY"),
        ];
        let e = verify_recipients(&ghost, &enrolled, &nodes)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("ghost"),
            "should name the invented recipient: {e}"
        );

        // A real node, but wrapped to a key it never published.
        let swapped_node = vec![
            rk("node:n1", "ATTACKER-KEY"),
            rk("trustee:laptop-a", "KEY-A"),
        ];
        let e = verify_recipients(&swapped_node, &enrolled, &nodes)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("does not match"),
            "a node key substitution must be caught too: {e}"
        );

        // An id that is neither shape has nothing to check against at all.
        let weird = vec![rk("node:n1", "NODEKEY"), rk("wat:x", "ATTACKER-KEY")];
        assert!(verify_recipients(&weird, &enrolled, &nodes).is_err());

        // A trustee recipient that is not enrolled — the same trick on the other shape.
        let fake_trustee = vec![
            rk("node:n1", "NODEKEY"),
            rk("trustee:laptop-a", "KEY-A"),
            rk("trustee:not-enrolled", "ATTACKER-KEY"),
        ];
        assert!(verify_recipients(&fake_trustee, &enrolled, &nodes).is_err());
    }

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
