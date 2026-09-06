// SPDX-License-Identifier: MIT

//! A minimal fleet **operator**, in Rust: watch the custom `CronJob` resource and
//! reconcile each one into a managed `App`. It talks to the API with fleet's own client
//! (`fleet_api::client` — a ureq agent), so it's just an API client; and it runs AS a
//! fleet App on the cluster it manages. This is the whole controller pattern:
//!
//!   read desired custom objects  ->  create/update lower-level resources to match
//!                                ->  write status back  ->  GC what's no longer wanted.
//!
//! Writes are idempotent (we only PUT when something actually changed), so the loop
//! doesn't react to its own writes.

use fleet_api::{List, Object};
use std::collections::BTreeSet;

const OWNER: &str = "cronjob-controller"; // label marking the Apps we manage

fn main() -> anyhow::Result<()> {
    let server = std::env::var("FLEET_API")
        .unwrap_or_else(|_| "http://127.0.0.1:7070".into())
        .trim_end_matches('/')
        .to_string();
    let http = fleet_api::client::build_agent();
    println!("[{OWNER}] starting; API={server}");
    loop {
        if let Err(e) = reconcile(&http, &server) {
            println!("[{OWNER}] reconcile retry: {e}");
        }
        std::thread::sleep(std::time::Duration::from_secs(3));
    }
}

fn list(http: &ureq::Agent, url: &str) -> anyhow::Result<Vec<Object>> {
    Ok(http.get(url).call()?.into_json::<List>()?.items)
}

fn reconcile(http: &ureq::Agent, server: &str) -> anyhow::Result<()> {
    let cronjobs = list(http, &format!("{server}/api/v1/cronjobs"))?;
    let mut managed: BTreeSet<(String, String)> = BTreeSet::new();
    for cj in &cronjobs {
        let (ns, name) = (&cj.metadata.namespace, &cj.metadata.name);
        let image = cj
            .spec
            .get("image")
            .and_then(|v| v.as_str())
            .unwrap_or("hello:1");
        let schedule = cj
            .spec
            .get("schedule")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let app = format!("{name}-run");
        managed.insert((ns.clone(), app.clone()));
        ensure_app(http, server, ns, &app, image)?;
        // report status back — only when it changed, so we don't loop on our own writes.
        let want = serde_json::json!({ "phase": "Active", "app": app, "schedule": schedule });
        if cj.status != want {
            let mut updated = cj.clone();
            updated.status = want;
            http.put(&format!("{server}/api/v1/cronjobs/{ns}/{name}"))
                .send_json(&updated)?;
            println!("[{OWNER}] CronJob {ns}/{name} -> manages App {app} (schedule '{schedule}')");
        }
    }
    // GC: delete Apps we own whose CronJob is gone.
    for a in list(http, &format!("{server}/api/v1/apps"))? {
        let owned = a.metadata.labels.get("managedBy").map(String::as_str) == Some(OWNER);
        let key = (a.metadata.namespace.clone(), a.metadata.name.clone());
        if owned && !managed.contains(&key) {
            http.delete(&format!("{server}/api/v1/apps/{}/{}", key.0, key.1))
                .call()?;
            println!("[{OWNER}] GC App {} (CronJob gone)", key.1);
        }
    }
    Ok(())
}

/// Create the managed App; if it already exists, update only when its image drifted.
fn ensure_app(
    http: &ureq::Agent,
    server: &str,
    ns: &str,
    name: &str,
    image: &str,
) -> anyhow::Result<()> {
    let mut app = Object::new("App", name);
    app.metadata.namespace = ns.to_string();
    app.metadata.labels.insert("managedBy".into(), OWNER.into());
    app.spec = serde_json::json!({ "image": image, "replicas": 1 });
    match http.post(&format!("{server}/api/v1/apps")).send_json(&app) {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(409, _)) => {
            let existing: Object = http
                .get(&format!("{server}/api/v1/apps/{ns}/{name}"))
                .call()?
                .into_json()?;
            if existing.spec.get("image") != app.spec.get("image") {
                let mut u = existing;
                u.spec = app.spec;
                http.put(&format!("{server}/api/v1/apps/{ns}/{name}"))
                    .send_json(&u)?;
            }
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}
