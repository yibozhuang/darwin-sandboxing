//! The `fleet` CLI client: a thin, synchronous REST client over the apiserver so
//! the orchestrator is usable from the command line — `get`, `apply -f`, `delete`,
//! `scale`. Manifests are YAML or JSON (both parse via the YAML reader). Kept
//! deliberately simple; the web UI uses the same REST surface.

use anyhow::{bail, Context, Result};
use fleet_api::{resolve, List, Object};

pub struct Client {
    base: String,
}

impl Client {
    pub fn new(server: &str) -> Self {
        Client {
            base: server.trim_end_matches('/').to_string(),
        }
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
        let plural = Self::plural(kind)?;
        let canon = resolve(kind).unwrap().kind;
        let items = match name {
            Some(n) => vec![ureq::get(&self.item_url(&plural, ns, n))
                .call()
                .map_err(nice)?
                .into_json::<Object>()?],
            None => {
                ureq::get(&format!("{}/api/v1/{plural}", self.base))
                    .call()
                    .map_err(nice)?
                    .into_json::<List>()?
                    .items
            }
        };
        print_table(&canon, &items);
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
        match ureq::post(&format!("{}/api/v1/{plural}", self.base)).send_json(&obj) {
            Ok(_) => println!("{}/{} created", obj.kind, obj.metadata.name),
            Err(ureq::Error::Status(409, _)) => {
                ureq::put(&self.item_url(&plural, &obj.metadata.namespace, &obj.metadata.name))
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
        ureq::delete(&self.item_url(&plural, ns, name))
            .call()
            .map_err(nice)?;
        println!("{kind}/{name} deleted");
        Ok(())
    }

    /// `scale <app> <replicas>` — patch an App's replica count.
    pub fn scale(&self, name: &str, replicas: u32, ns: &str) -> Result<()> {
        let plural = Self::plural("App")?;
        let url = self.item_url(&plural, ns, name);
        let mut obj: Object = ureq::get(&url).call().map_err(nice)?.into_json()?;
        obj.spec["replicas"] = serde_json::json!(replicas);
        ureq::put(&url).send_json(&obj).map_err(nice)?;
        println!("App/{name} scaled to {replicas}");
        Ok(())
    }
}

/// Turn a manifest (YAML or JSON) into an Object.
pub fn parse_manifest(text: &str) -> Result<Object> {
    serde_norway::from_str(text).context("parsing manifest (expected YAML or JSON)")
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
    if items.is_empty() {
        println!("No {kind} found.");
        return;
    }
    match kind {
        "App" => {
            println!("{:<20} {:<8} {:<28} AGE", "NAME", "READY", "IMAGE");
            for o in items {
                let want = o.spec.get("replicas").and_then(|v| v.as_u64()).unwrap_or(1);
                let ready = o
                    .status
                    .get("readyReplicas")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let image = o.spec.get("image").and_then(|v| v.as_str()).unwrap_or("-");
                println!(
                    "{:<20} {:<8} {:<28} {}",
                    o.metadata.name,
                    format!("{ready}/{want}"),
                    image,
                    age(o)
                );
            }
        }
        "Node" => {
            println!("{:<20} {:<8} {:<10} AGE", "NAME", "READY", "SANDBOXES");
            for o in items {
                let ready = o.status.get("ready").and_then(|v| v.as_bool()).unwrap_or(false);
                let n = o
                    .status
                    .get("sandbox_count")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                println!(
                    "{:<20} {:<8} {:<10} {}",
                    o.metadata.name,
                    if ready { "Ready" } else { "NotReady" },
                    n,
                    age(o)
                );
            }
        }
        _ => {
            println!("{:<24} {:<16} AGE", "NAME", "NAMESPACE");
            for o in items {
                println!(
                    "{:<24} {:<16} {}",
                    o.metadata.name,
                    o.metadata.namespace,
                    age(o)
                );
            }
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_yaml_and_json_manifests() {
        let y = parse_manifest("kind: App\nmetadata:\n  name: web\nspec:\n  image: x:1\n").unwrap();
        assert_eq!(y.kind, "App");
        assert_eq!(y.metadata.name, "web");
        assert_eq!(y.spec["image"], "x:1");

        let j = parse_manifest(r#"{"kind":"App","metadata":{"name":"api"},"spec":{"image":"a:1"}}"#)
            .unwrap();
        assert_eq!(j.metadata.name, "api");
    }
}
