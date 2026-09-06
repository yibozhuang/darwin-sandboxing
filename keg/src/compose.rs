// SPDX-License-Identifier: MIT

//! `keg compose` — declare a set of sandboxes in one file and bring them up or
//! down together. Each service becomes a managed instance named `<project>-<svc>`;
//! orchestration is a thin layer over `keg::{builder, instance}`.
//!
//! Beyond the basics it supports: `depends_on` start-ordering, `${VAR}`/`.env`
//! interpolation of the compose file, per-service `env_file`, and loopback-based
//! service discovery — a service that `expose`s a port has its address injected
//! into dependents as `<NAME>_ADDR`/`<NAME>_HOST`/`<NAME>_PORT` (sandboxes share
//! the host loopback, so `127.0.0.1:<port>` reaches the peer).
//!
//! Example `keg-compose.yml`:
//! ```yaml
//! services:
//!   api:
//!     build: ./api/Dsbxfile
//!     network: true
//!     expose: 8080            # peers get API_ADDR=127.0.0.1:8080
//!   web:
//!     image: web:1
//!     depends_on: [api]       # started after api; gets API_ADDR injected
//!     network: true
//! ```

use crate::runtime::RunOpts;
use crate::{builder, instance};
use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Deserialize)]
pub struct Compose {
    /// Project name (default: the compose file's directory name).
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub services: BTreeMap<String, Service>,
    /// Declared networks. Presence enables isolated networking (root): services
    /// only reach peers that share a network. Empty = flat default network.
    #[serde(default)]
    pub networks: BTreeMap<String, NetworkDef>,
}

/// A network declaration (docker-compose-shaped; options reserved for later).
#[derive(Deserialize, Default, Clone)]
pub struct NetworkDef {}

#[derive(Deserialize, Default, Clone)]
pub struct Service {
    /// Image tag to run (use this or `build`).
    pub image: Option<String>,
    /// Path to a Dsbxfile (relative to the compose file) to build, then run.
    pub build: Option<String>,
    /// Other services that must start before this one.
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Networks this service attaches to (must be declared at top level). With
    /// isolated networking, the service can only reach peers sharing a network.
    #[serde(default)]
    pub networks: Vec<String>,
    /// Profiles this service belongs to; if set, it starts only when one of them
    /// is active (`keg compose --profile NAME ...` or COMPOSE_PROFILES).
    #[serde(default)]
    pub profiles: Vec<String>,
    /// Port this service listens on; injected into dependents for discovery.
    pub expose: Option<u16>,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    /// Files of `KEY=VALUE` lines (relative to the compose file) loaded as env.
    #[serde(default)]
    pub env_file: Vec<String>,
    /// Host paths shared in: `PATH` (rw) or `PATH:ro`.
    #[serde(default)]
    pub volumes: Vec<String>,
    pub memory: Option<u64>,
    pub cpus: Option<u32>,
    #[serde(default)]
    pub network: bool,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub gpu: bool,
    #[serde(default)]
    pub strict: bool,
    /// Auto-restart policy: no | on-failure[:N] | always | unless-stopped.
    pub restart: Option<String>,
}

impl Service {
    /// Base run options (filesystem + capabilities); env is filled in by `up`.
    fn run_opts(&self) -> RunOpts {
        let (mut mounts, mut mounts_ro) = (Vec::new(), Vec::new());
        for v in &self.volumes {
            if let Some(p) = v.strip_suffix(":ro") {
                mounts_ro.push(p.to_string());
            } else if let Some(p) = v.strip_suffix(":rw") {
                mounts.push(p.to_string());
            } else {
                mounts.push(v.clone());
            }
        }
        RunOpts {
            env: self.env.clone(),
            mounts,
            mounts_ro,
            command: self.command.clone(),
            memory: self.memory,
            cpus: self.cpus,
            network: self.network,
            ports: self.ports.clone(),
            gpu: self.gpu,
            strict: self.strict,
            show_procs: false,
            restart: self.restart.clone(),
            // compose runs as the invoking user; per-sandbox uids are an orchestrator
            // concern, and nothing here hands out the addresses one would be derived from.
            uid: None,
            gid: None,
            // Unmanaged: reserving ports only means something once each sandbox has its own
            // address. Here they share the host's, so declaring this managed would deny
            // every bind and stop the services from listening at all.
            listen_ports: None,
            listen_self: false,
        }
    }
}

/// Parse a `KEY=VALUE` env file (skips blanks/`#`, strips surrounding quotes).
fn parse_env_file(path: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Ok(text) = std::fs::read_to_string(path) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let v = v.trim().trim_matches('"').trim_matches('\'');
                out.push((k.trim().to_string(), v.to_string()));
            }
        }
    }
    out
}

/// Substitute `${VAR}`, `${VAR:-default}`, and `$VAR` from `vars`.
fn interpolate(text: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        match chars.peek().copied() {
            Some('{') => {
                chars.next();
                let mut inner = String::new();
                let mut closed = false;
                for ic in chars.by_ref() {
                    if ic == '}' {
                        closed = true;
                        break;
                    }
                    inner.push(ic);
                }
                if !closed {
                    out.push_str("${");
                    out.push_str(&inner);
                    continue;
                }
                let (name, default) = match inner.split_once(":-") {
                    Some((n, d)) => (n, Some(d.to_string())),
                    None => (inner.as_str(), None),
                };
                let val = vars
                    .get(name)
                    .cloned()
                    .filter(|v| !v.is_empty())
                    .or(default)
                    .unwrap_or_default();
                out.push_str(&val);
            }
            Some(c2) if c2.is_ascii_alphabetic() || c2 == '_' => {
                let mut name = String::new();
                while let Some(&nc) = chars.peek() {
                    if nc.is_ascii_alphanumeric() || nc == '_' {
                        name.push(nc);
                        chars.next();
                    } else {
                        break;
                    }
                }
                out.push_str(&vars.get(&name).cloned().unwrap_or_default());
            }
            _ => out.push('$'),
        }
    }
    out
}

pub fn load(file: &Path) -> Result<Compose> {
    let raw =
        std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    // Interpolation vars: a sibling `.env` provides defaults; the shell env wins.
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    if let Some(dir) = file.parent() {
        for (k, v) in parse_env_file(&dir.join(".env")) {
            vars.insert(k, v);
        }
    }
    vars.extend(std::env::vars());
    let text = interpolate(&raw, &vars);

    let c: Compose =
        serde_norway::from_str(&text).with_context(|| format!("parsing {}", file.display()))?;
    if c.services.is_empty() {
        anyhow::bail!("no [services.*] in {}", file.display());
    }
    for (svc, def) in &c.services {
        for dep in &def.depends_on {
            if !c.services.contains_key(dep) {
                anyhow::bail!("service '{svc}' depends_on unknown service '{dep}'");
            }
        }
        for net in &def.networks {
            if !c.networks.contains_key(net) {
                anyhow::bail!("service '{svc}' joins undeclared network '{net}' (add it under top-level `networks:`)");
            }
        }
    }
    Ok(c)
}

/// True if the project uses isolated networking (any service attaches to a network).
fn uses_networks(c: &Compose) -> bool {
    c.services.values().any(|s| !s.networks.is_empty())
}

/// Build the network plan from the services' network membership.
fn net_plan(c: &Compose, project: &str) -> crate::network::Plan {
    let membership: BTreeMap<String, Vec<String>> = c
        .services
        .iter()
        .filter(|(_, s)| !s.networks.is_empty())
        .map(|(n, s)| (n.clone(), s.networks.clone()))
        .collect();
    crate::network::plan(project, &membership)
}

fn project_name(c: &Compose, file: &Path) -> String {
    c.name.clone().unwrap_or_else(|| {
        file.parent()
            .and_then(|p| p.file_name())
            .map(|s| s.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty() && s != ".")
            .unwrap_or_else(|| "keg".into())
    })
}

fn iname(project: &str, svc: &str) -> String {
    format!("{project}-{svc}")
}

/// Tag for a service built from `build:` — the service's `image:` when set
/// (docker semantics: `image` names what `build` produces), else derived from
/// project + service, so the Dsbxfile stays name-free and two projects sharing
/// one never collide.
fn build_tag(def: &Service, project: &str, svc: &str) -> String {
    def.image
        .clone()
        .unwrap_or_else(|| format!("{project}-{svc}:latest"))
}

/// Topological start order honoring `depends_on` (deps first). Errors on cycles.
fn order(c: &Compose) -> Result<Vec<String>> {
    let mut indeg: BTreeMap<String, usize> = c
        .services
        .iter()
        .map(|(n, d)| (n.clone(), d.depends_on.len()))
        .collect();
    let mut ready: Vec<String> = indeg
        .iter()
        .filter(|(_, &d)| d == 0)
        .map(|(n, _)| n.clone())
        .collect();
    let mut out = Vec::new();
    while !ready.is_empty() {
        ready.sort();
        let n = ready.remove(0);
        for (svc, def) in &c.services {
            if def.depends_on.contains(&n) {
                let e = indeg.get_mut(svc).unwrap();
                *e -= 1;
                if *e == 0 {
                    ready.push(svc.clone());
                }
            }
        }
        out.push(n);
    }
    if out.len() != c.services.len() {
        anyhow::bail!("depends_on has a cycle");
    }
    Ok(out)
}

/// Discovery env from a service's exposed dependencies (shared host loopback).
fn discovery_env(c: &Compose, def: &Service) -> Vec<String> {
    let mut out = Vec::new();
    for dep in &def.depends_on {
        if let Some(port) = c.services.get(dep).and_then(|d| d.expose) {
            let up = dep.to_uppercase().replace('-', "_");
            out.push(format!("{up}_HOST=127.0.0.1"));
            out.push(format!("{up}_PORT={port}"));
            out.push(format!("{up}_ADDR=127.0.0.1:{port}"));
        }
    }
    out
}

/// Full run options: env_file(s) + discovery vars + the service's own `env`
/// (later entries win), on top of the base filesystem/capability options.
fn full_opts(def: &Service, ctx: Option<&Path>, discovery: &[String]) -> RunOpts {
    let mut env = Vec::new();
    for ef in &def.env_file {
        let p = ctx.map(|c| c.join(ef)).unwrap_or_else(|| ef.into());
        for (k, v) in parse_env_file(&p) {
            env.push(format!("{k}={v}"));
        }
    }
    env.extend(discovery.iter().cloned());
    env.extend(def.env.iter().cloned());
    let mut o = def.run_opts();
    o.env = env;
    o
}

/// Collect the requested services plus their transitive `depends_on`.
fn targets(c: &Compose, only: &[String]) -> Result<BTreeSet<String>> {
    if only.is_empty() {
        return Ok(c.services.keys().cloned().collect());
    }
    let mut set = BTreeSet::new();
    let mut stack = only.to_vec();
    while let Some(s) = stack.pop() {
        if !c.services.contains_key(&s) {
            anyhow::bail!("no service '{s}' in compose file");
        }
        if set.insert(s.clone()) {
            stack.extend(c.services[&s].depends_on.iter().cloned());
        }
    }
    Ok(set)
}

/// A service runs if it has no `profiles` or shares one with the active set.
fn profile_enabled(def: &Service, active: &[String]) -> bool {
    def.profiles.is_empty() || def.profiles.iter().any(|p| active.contains(p))
}

/// Services `up` will start: targets (explicit + deps) in dependency order, minus
/// profile-disabled ones — unless a service is named explicitly.
fn up_set(c: &Compose, only: &[String], active: &[String]) -> Result<Vec<String>> {
    let wanted = targets(c, only)?;
    let explicit = !only.is_empty();
    Ok(order(c)?
        .into_iter()
        .filter(|s| wanted.contains(s))
        .filter(|s| explicit || profile_enabled(&c.services[s], active))
        .collect())
}

/// Build (if requested) + start services in dependency order, detached.
/// With no `only`, brings up the whole project; otherwise those + their deps.
/// `active` is the set of enabled profiles.
pub fn up(file: &Path, only: &[String], no_cache: bool, active: &[String]) -> Result<()> {
    let c = load(file)?;
    let project = project_name(&c, file);
    let ctx = file.parent().filter(|p| !p.as_os_str().is_empty());

    // Isolated networking: provision the pf fabric + per-service uids/IPs (root).
    let plan = if uses_networks(&c) {
        if !crate::network::is_root() {
            anyhow::bail!(
                "this project declares `networks:` — isolated networking needs root; \
                 run `sudo keg compose up` (or remove networks for the flat default)"
            );
        }
        let p = net_plan(&c, &project);
        crate::network::up(&p).context("setting up isolated networks")?;
        println!(
            "networks up: {}",
            p.nets.keys().cloned().collect::<Vec<_>>().join(", ")
        );
        Some(p)
    } else {
        None
    };

    for svc in up_set(&c, only, active)? {
        let def = &c.services[&svc];
        let image = match (&def.build, &def.image) {
            (Some(b), _) => {
                let dsbxfile = ctx.map(|c| c.join(b)).unwrap_or_else(|| b.into());
                builder::build_dsbxfile(
                    &dsbxfile,
                    None,
                    Some(&build_tag(def, &project, &svc)),
                    &BTreeMap::new(),
                    false,
                    no_cache,
                )?
                .tag
            }
            (None, Some(img)) => img.clone(),
            (None, None) => anyhow::bail!("service '{svc}' needs `image` or `build`"),
        };
        // Discovery: flat env-based by default; network-scoped when isolated.
        let discovery = match &plan {
            Some(p) => net_discovery(&c, p, &svc),
            None => discovery_env(&c, def),
        };
        let mut opts = full_opts(def, ctx, &discovery);
        if let Some(p) = &plan {
            let s = &p.svcs[&svc];
            opts.uid = Some(s.uid);
            // tell the workload its own IP(s) so it binds the right interface
            if let Some(ip) = s.ips.values().next() {
                opts.env.push(format!("KEG_IP={ip}"));
            }
            for (net, ip) in &s.ips {
                opts.env.push(format!(
                    "KEG_IP_{}={ip}",
                    net.to_uppercase().replace('-', "_")
                ));
            }
        }
        let name = iname(&project, &svc);
        let _ = instance::remove(&name, true); // re-create on `up`
        instance::create(&name, &image, &opts)
            .with_context(|| format!("starting service '{svc}'"))?;
        println!("started {name}  ({image})");
    }
    Ok(())
}

/// Discovery env for isolated networks: a peer that shares a network is reachable
/// at its IP on that network; emit `<PEER>_ADDR`/`HOST`/`PORT` (port from `expose`).
fn net_discovery(c: &Compose, plan: &crate::network::Plan, svc: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (peer, ip) in crate::network::shared_peer_ips(plan, svc) {
        let up = peer.to_uppercase().replace('-', "_");
        out.push(format!("{up}_HOST={ip}"));
        if let Some(port) = c.services.get(&peer).and_then(|d| d.expose) {
            out.push(format!("{up}_PORT={port}"));
            out.push(format!("{up}_ADDR={ip}:{port}"));
        }
    }
    out
}

/// Build the images of services that have `build:` (subset or all), without running.
pub fn build(file: &Path, only: &[String], no_cache: bool) -> Result<()> {
    let c = load(file)?;
    let project = project_name(&c, file);
    let ctx = file.parent().filter(|p| !p.as_os_str().is_empty());
    let mut built = false;
    for svc in selected(&c, only)? {
        let def = &c.services[&svc];
        if let Some(b) = &def.build {
            let dsbxfile = ctx.map(|c| c.join(b)).unwrap_or_else(|| b.into());
            let r = builder::build_dsbxfile(
                &dsbxfile,
                None,
                Some(&build_tag(def, &project, &svc)),
                &BTreeMap::new(),
                false,
                no_cache,
            )?;
            println!(
                "built {svc} -> {}{}",
                r.tag,
                if r.cached { " (cached)" } else { "" }
            );
            built = true;
        }
    }
    if !built {
        println!("no services with `build:` to build");
    }
    Ok(())
}

/// Print the resolved project: start order, image/build, deps, and discovery vars.
pub fn config(file: &Path) -> Result<()> {
    let c = load(file)?;
    println!("project: {}", project_name(&c, file));
    println!("services (start order):");
    for svc in order(&c)? {
        let def = &c.services[&svc];
        let src = match (&def.build, &def.image) {
            (Some(b), _) => format!("build {b}"),
            (_, Some(i)) => format!("image {i}"),
            _ => "(none)".into(),
        };
        print!("  {svc:<14} {src}");
        if let Some(p) = def.expose {
            print!("  expose {p}");
        }
        if !def.depends_on.is_empty() {
            print!("  depends_on {:?}", def.depends_on);
        }
        if !def.profiles.is_empty() {
            print!("  profiles {:?}", def.profiles);
        }
        if let Some(r) = &def.restart {
            print!("  restart {r}");
        }
        if !def.networks.is_empty() {
            print!("  networks {:?}", def.networks);
        }
        let disco = discovery_env(&c, def);
        if !disco.is_empty() {
            let addrs: Vec<&String> = disco.iter().filter(|e| e.contains("_ADDR=")).collect();
            print!("  -> {addrs:?}");
        }
        println!();
    }
    Ok(())
}

/// Stop + remove every service of the project (plus orphans if requested).
pub fn down(file: &Path, remove_orphans: bool) -> Result<()> {
    let c = load(file)?;
    let project = project_name(&c, file);
    // Stop in reverse dependency order so dependents go before their deps.
    let mut names: Vec<String> = order(&c)?
        .into_iter()
        .rev()
        .map(|s| iname(&project, &s))
        .collect();
    if remove_orphans {
        let known: BTreeSet<String> = names.iter().cloned().collect();
        for inst in project_instances(&project) {
            if !known.contains(&inst) {
                names.push(inst);
            }
        }
    }
    for name in names {
        if instance::get(&name).is_some() {
            instance::remove(&name, true)?;
            println!("removed {name}");
        }
    }
    // Tear down the isolated-network fabric, if any.
    if uses_networks(&c) && crate::network::is_root() {
        let _ = crate::network::down(&net_plan(&c, &project));
        println!("networks down");
    }
    Ok(())
}

/// List the project's services + their status.
pub fn ps(file: &Path) -> Result<()> {
    let c = load(file)?;
    let project = project_name(&c, file);
    println!("{:<24} {:<10} PID", "NAME", "STATUS");
    for svc in c.services.keys() {
        let name = iname(&project, svc);
        let (st, pid) = if instance::get(&name).is_some() {
            instance::status(&name)
        } else {
            ("-".into(), "-".into())
        };
        println!("{name:<24} {st:<10} {pid}");
    }
    Ok(())
}

/// Instance names that belong to a project (`<project>-*`).
fn project_instances(project: &str) -> Vec<String> {
    let prefix = format!("{project}-");
    instance::list()
        .into_iter()
        .map(|i| i.name)
        .filter(|n| n.starts_with(&prefix))
        .collect()
}

/// Service names to act on, in dependency order; empty `only` means all.
fn selected(c: &Compose, only: &[String]) -> Result<Vec<String>> {
    let ord = order(c)?;
    if only.is_empty() {
        return Ok(ord);
    }
    for s in only {
        if !c.services.contains_key(s) {
            anyhow::bail!("no service '{s}' in compose file");
        }
    }
    Ok(ord.into_iter().filter(|s| only.contains(s)).collect())
}

/// Resolve `<project>-<service>`, erroring if the service isn't in the file.
fn service_instance(file: &Path, service: &str) -> Result<String> {
    let c = load(file)?;
    if !c.services.contains_key(service) {
        anyhow::bail!("no service '{service}' in {}", file.display());
    }
    Ok(iname(&project_name(&c, file), service))
}

/// Show service output: one service, or all (with headers) when none is named.
pub fn logs(file: &Path, only: &[String]) -> Result<()> {
    let c = load(file)?;
    let project = project_name(&c, file);
    let svcs = selected(&c, only)?;
    let many = svcs.len() > 1;
    for svc in svcs {
        let name = iname(&project, &svc);
        if instance::get(&name).is_none() {
            continue;
        }
        if many {
            println!("=== {svc} ===");
        }
        let _ = instance::forward(&name, "logs", &[]);
    }
    Ok(())
}

/// Run a command inside one service's sandbox.
pub fn exec(file: &Path, service: &str, command: &[String]) -> Result<()> {
    instance::forward(&service_instance(file, service)?, "exec", command)
}

/// One-off: run a service's image foreground (not the managed instance), with the
/// service's config + discovery env and an optional command override. Builds the
/// image first if the service uses `build:`. Dependencies are not auto-started.
pub fn run(file: &Path, service: &str, command: &[String], no_cache: bool) -> Result<()> {
    let c = load(file)?;
    let ctx = file.parent().filter(|p| !p.as_os_str().is_empty());
    let def = c
        .services
        .get(service)
        .with_context(|| format!("no service '{service}' in {}", file.display()))?;
    let image = match (&def.build, &def.image) {
        (Some(b), _) => {
            let dsbxfile = ctx.map(|c| c.join(b)).unwrap_or_else(|| b.into());
            builder::build_dsbxfile(
                &dsbxfile,
                None,
                Some(&build_tag(def, &project_name(&c, file), service)),
                &BTreeMap::new(),
                false,
                no_cache,
            )?
            .tag
        }
        (None, Some(img)) => img.clone(),
        (None, None) => anyhow::bail!("service '{service}' needs `image` or `build`"),
    };
    let mut opts = full_opts(def, ctx, &discovery_env(&c, def));
    if !command.is_empty() {
        opts.command = command.to_vec();
    }
    crate::runtime::run_image(&image, &opts)
}

/// Restart services from their bundles (subset or all), in dependency order.
pub fn restart(file: &Path, only: &[String]) -> Result<()> {
    let c = load(file)?;
    let project = project_name(&c, file);
    for svc in selected(&c, only)? {
        let name = iname(&project, &svc);
        if instance::get(&name).is_some() {
            instance::restart(&name)?;
            println!("restarted {name}");
        }
    }
    Ok(())
}

/// Send a signal (default TERM) to services, in reverse dependency order.
pub fn signal(file: &Path, only: &[String], sig: &str) -> Result<()> {
    let c = load(file)?;
    let project = project_name(&c, file);
    for svc in selected(&c, only)?.into_iter().rev() {
        let name = iname(&project, &svc);
        if instance::get(&name).is_some() {
            let _ = instance::forward(&name, "kill", &[sig.to_string()]);
            println!("sent {sig} to {name}");
        }
    }
    Ok(())
}

/// Remove services' records (and sandboxes/bundles), subset or all.
pub fn rm(file: &Path, only: &[String]) -> Result<()> {
    let c = load(file)?;
    let project = project_name(&c, file);
    for svc in selected(&c, only)?.into_iter().rev() {
        let name = iname(&project, &svc);
        if instance::get(&name).is_some() {
            instance::remove(&name, true)?;
            println!("removed {name}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(body: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "keg-compose-ut-{}-{}",
            std::process::id(),
            body.len()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("keg-compose.yml");
        std::fs::write(&f, body).unwrap();
        f
    }

    #[test]
    fn parses_services_and_run_opts() {
        let f = write(
            r#"
name: proj
services:
  api:
    build: ./api/Dsbxfile
    env: ["A=1"]
    volumes: ["/data", "/secrets:ro"]
    network: true
    ports: [443]
  db:
    image: db:1
    memory: 1024
"#,
        );
        let c = load(&f).unwrap();
        assert_eq!(c.services.len(), 2);
        assert_eq!(project_name(&c, &f), "proj");
        let api = c.services["api"].run_opts();
        assert_eq!(api.mounts, vec!["/data"]);
        assert_eq!(api.mounts_ro, vec!["/secrets"]);
        assert!(api.network);
        assert_eq!(api.ports, vec![443]);
        assert_eq!(c.services["db"].run_opts().memory, Some(1024));
    }

    #[test]
    fn project_name_defaults_to_dir() {
        let c = Compose {
            name: None,
            services: BTreeMap::new(),
            networks: BTreeMap::new(),
        };
        assert_eq!(
            project_name(&c, Path::new("/home/me/myapp/keg-compose.yml")),
            "myapp"
        );
    }

    #[test]
    fn empty_services_is_an_error() {
        assert!(load(&write("name: x\n")).is_err());
    }

    #[test]
    fn depends_on_orders_and_rejects_cycles_and_unknowns() {
        let f = write(
            r#"
services:
  a:
    image: a:1
  b:
    image: b:1
    depends_on: [a]
  c:
    image: c:1
    depends_on: [b]
"#,
        );
        let c = load(&f).unwrap();
        assert_eq!(order(&c).unwrap(), vec!["a", "b", "c"]);

        let cyc = load(&write(
            "services:\n  a:\n    image: a\n    depends_on: [b]\n  b:\n    image: b\n    depends_on: [a]\n",
        ))
        .unwrap();
        assert!(order(&cyc).is_err());

        assert!(load(&write(
            "services:\n  a:\n    image: a\n    depends_on: [nope]\n"
        ))
        .is_err());
    }

    #[test]
    fn profiles_gate_the_up_set() {
        let c = load(&write(
            "services:\n  web:\n    image: web:1\n  debugger:\n    image: dbg:1\n    profiles: [debug]\n",
        ))
        .unwrap();
        // default: only non-profiled services
        assert_eq!(up_set(&c, &[], &[]).unwrap(), vec!["web"]);
        // profile active: both
        assert_eq!(
            up_set(&c, &[], &["debug".to_string()]).unwrap(),
            vec!["debugger", "web"]
        );
        // explicitly named: started regardless of profile
        assert_eq!(
            up_set(&c, &["debugger".to_string()], &[]).unwrap(),
            vec!["debugger"]
        );
    }

    #[test]
    fn selected_filters_and_orders() {
        let c = load(&write(
            "services:\n  a:\n    image: a:1\n  b:\n    image: b:1\n    depends_on: [a]\n",
        ))
        .unwrap();
        assert_eq!(selected(&c, &[]).unwrap(), vec!["a", "b"]);
        assert_eq!(selected(&c, &["b".to_string()]).unwrap(), vec!["b"]);
        assert!(selected(&c, &["nope".to_string()]).is_err());
    }

    #[test]
    fn discovery_injects_exposed_dep_address() {
        let f = write(
            r#"
services:
  api:
    image: api:1
    expose: 8080
  web:
    image: web:1
    depends_on: [api]
    env: ["OWN=1"]
"#,
        );
        let c = load(&f).unwrap();
        let web = &c.services["web"];
        let opts = full_opts(web, None, &discovery_env(&c, web));
        assert!(opts.env.contains(&"API_ADDR=127.0.0.1:8080".to_string()));
        assert!(opts.env.contains(&"API_HOST=127.0.0.1".to_string()));
        assert!(opts.env.contains(&"API_PORT=8080".to_string()));
        // service's own env still present and last (wins)
        assert_eq!(opts.env.last().unwrap(), "OWN=1");
    }

    #[test]
    fn restart_flows_into_run_opts() {
        let c = load(&write(
            "services:\n  svc:\n    image: s:1\n    restart: on-failure:3\n",
        ))
        .unwrap();
        assert_eq!(
            c.services["svc"].run_opts().restart.as_deref(),
            Some("on-failure:3")
        );
    }

    #[test]
    fn interpolation_and_env_file() {
        std::env::set_var("KEG_UT_TAG", "v9");
        let f = write(
            "services:\n  app:\n    image: app:${KEG_UT_TAG}\n    env: [\"X=${MISSING:-fallback}\"]\n",
        );
        let c = load(&f).unwrap();
        assert_eq!(c.services["app"].image.as_deref(), Some("app:v9"));
        assert_eq!(c.services["app"].env, vec!["X=fallback"]);
        std::env::remove_var("KEG_UT_TAG");

        // env_file is loaded relative to the compose file
        let f2 = write("services:\n  app:\n    image: app:1\n    env_file: [\"svc.env\"]\n");
        std::fs::write(
            f2.parent().unwrap().join("svc.env"),
            "PORT=8080\n# c\nK=v\n",
        )
        .unwrap();
        let c2 = load(&f2).unwrap();
        let opts = full_opts(&c2.services["app"], f2.parent(), &[]);
        assert!(opts.env.contains(&"PORT=8080".to_string()));
        assert!(opts.env.contains(&"K=v".to_string()));
    }
}
