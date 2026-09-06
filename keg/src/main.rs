// SPDX-License-Identifier: MIT

//! keg — a CLI for sandboxed images on macOS, built on the dsbx
//! runtime. Manages images (build/pull/push/images/rmi), containers
//! (run/ps/logs/stop/exec/stats/restart/rm), and multi-sandbox projects
//! (compose). Thin CLI over the `keg` library.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use keg::runtime::RunOpts;
use keg::{config, image, instance, runtime, store};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "keg", about = "Sandboxed images for macOS, on dsbx")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Build an image from a Dsbxfile (--file) or a prepared bundle dir. Stored by tag.
    Build {
        bundle: Option<PathBuf>,
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Name the image (name:tag). Untagged builds get a generated unique tag.
        #[arg(short, long)]
        tag: Option<String>,
        /// Set a build arg (KEY=VAL), substituted as ${KEY}. Repeatable.
        #[arg(long = "build-arg")]
        build_arg: Vec<String>,
        /// Run Dsbxfile RUN steps directly instead of jailed under dsbx.
        #[arg(long)]
        no_sandbox_build: bool,
        /// Ignore the build cache and rebuild from scratch.
        #[arg(long)]
        no_cache: bool,
    },
    /// Show or set CLI defaults (~/.keg/config.toml).
    Config {
        /// Set the default registry prefix for short push targets (e.g. ghcr.io/me).
        #[arg(long = "default-registry", alias = "registry")]
        default_registry: Option<String>,
        /// Mark a registry as plain-HTTP, no TLS (e.g. registry.internal:5000).
        /// Repeatable; omit the port to match any port on that host.
        #[arg(long = "insecure-registry", value_name = "HOST[:PORT]")]
        insecure_registry: Vec<String>,
    },
    /// Bring a multi-sandbox project up/down from a compose file (YAML).
    Compose {
        /// Compose file (default: keg-compose.yml, then keg-compose.yaml).
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        /// Enable a profile (repeatable; also reads COMPOSE_PROFILES).
        #[arg(long = "profile")]
        profiles: Vec<String>,
        #[command(subcommand)]
        action: ComposeCmd,
    },
    /// Write a starter Dsbxfile.
    Init {
        #[arg(default_value = "Dsbxfile")]
        path: PathBuf,
    },
    /// Show an image's or container's command, env, isolation, and metadata.
    Inspect { name: String },
    /// List images in the local store.
    #[command(visible_alias = "list")]
    Images,
    /// Remove an image from the local store.
    Rmi { reference: String },
    /// Pull an image from a registry into the store (creds: $KEG_USER/$KEG_PASS).
    Pull {
        reference: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Push a stored tag or oci-layout to a registry. With no target, uses the
    /// default registry from `keg config`.
    Push {
        image: String,
        reference: Option<String>,
    },
    /// Store registry credentials in ~/.keg/auth.json (token read from stdin).
    Login {
        #[arg(short, long)]
        user: String,
    },
    /// Add another tag for an existing image.
    Tag { src: String, dst: String },
    /// Export an image to a tar.gz file for offline transfer.
    Save {
        image: String,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Import an image from a tar.gz produced by `keg save`.
    Load { input: PathBuf },
    /// Garbage-collect unreferenced blobs in the store.
    Prune,
    /// Unpack an oci-layout into a bundle dir.
    Unpack {
        layout: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Run an image: foreground, or detached as a named container with --detach.
    Run {
        /// Detached: create a named, managed container.
        #[arg(short, long)]
        detach: bool,
        /// Container name (detached). Auto-generated if omitted.
        #[arg(long)]
        name: Option<String>,
        /// Set/override an env var (KEY=VAL). Repeatable.
        #[arg(short, long)]
        env: Vec<String>,
        /// Share a host path into the sandbox: PATH (read+write) or PATH:ro
        /// (read-only). Repeatable.
        #[arg(short, long)]
        volume: Vec<String>,
        /// Memory cap in bytes.
        #[arg(long)]
        memory: Option<u64>,
        /// CPU cap as percent of one core.
        #[arg(long)]
        cpus: Option<u32>,
        /// Force all network on for this run.
        #[arg(long)]
        network: bool,
        /// Allow outbound only on these TCP ports (e.g. -p 443). Repeatable.
        #[arg(short = 'p', long = "port")]
        port: Vec<u16>,
        /// Force GPU (Metal) on for this run.
        #[arg(long)]
        gpu: bool,
        /// Strict lockdown (also denies mach-lookup; breaks GPU/network frameworks).
        #[arg(long)]
        strict: bool,
        /// Show other processes (disable the default process-hiding).
        #[arg(long)]
        show_procs: bool,
        /// Auto-restart (detached): no | on-failure[:N] | always | unless-stopped.
        #[arg(long)]
        restart: Option<String>,
        image: String,
        /// Override the image's command (everything after the image).
        #[arg(trailing_var_arg = true)]
        command: Vec<String>,
    },
    /// List containers. By default only running; -a shows all.
    Ps {
        #[arg(short, long)]
        all: bool,
    },
    /// Show a container's captured output.
    Logs {
        name: String,
        #[arg(short = 'e', long)]
        stderr: bool,
    },
    /// Show processes running inside a container.
    Top { name: String },
    /// Stream live resource-usage events for a container.
    Events {
        name: String,
        #[arg(long, default_value = "5")]
        interval: u64,
    },
    /// Copy files between the host and a container's bundle (NAME:path on one side).
    Cp { src: String, dst: String },
    /// Show store disk usage.
    Df,
    /// Print keg and dsbx versions.
    Version,
    /// Stop a container (SIGTERM its tree).
    Stop { name: String },
    /// Send a signal to a container (default TERM).
    Kill {
        name: String,
        #[arg(default_value = "TERM")]
        signal: String,
    },
    /// Run a command inside a container under the same confinement.
    Exec {
        name: String,
        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },
    /// Live resource usage for a container.
    Stats { name: String },
    /// Restart a container from its bundle.
    Restart { name: String },
    /// Remove a container (its sandbox, bundle, and record).
    Rm {
        name: String,
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum ComposeCmd {
    /// Build (if needed) + start services, detached. With names, only those
    /// (plus their dependencies); otherwise the whole project.
    Up {
        /// Rebuild services that have a `build` even if cached.
        #[arg(long)]
        no_cache: bool,
        services: Vec<String>,
    },
    /// Stop + remove all services.
    Down {
        /// Also remove project containers no longer in the compose file.
        #[arg(long)]
        remove_orphans: bool,
    },
    /// Build service images without starting them.
    Build {
        #[arg(long)]
        no_cache: bool,
        services: Vec<String>,
    },
    /// Validate the compose file and print the resolved project.
    Config,
    /// List the project's services and their status.
    Ps,
    /// Show service output (all services, or the named ones).
    Logs { services: Vec<String> },
    /// Run a command inside a service's sandbox.
    Exec {
        service: String,
        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },
    /// One-off: run a service's image foreground with an optional command.
    Run {
        #[arg(long)]
        no_cache: bool,
        service: String,
        #[arg(trailing_var_arg = true)]
        command: Vec<String>,
    },
    /// Restart services from their bundles (all, or the named ones).
    Restart { services: Vec<String> },
    /// Start (re-run) stopped services (all, or the named ones).
    Start { services: Vec<String> },
    /// Stop services with SIGTERM (all, or the named ones).
    Stop { services: Vec<String> },
    /// Send a signal to services (default TERM).
    Kill {
        #[arg(long, default_value = "TERM")]
        signal: String,
        services: Vec<String>,
    },
    /// Remove services' containers (all, or the named ones).
    Rm { services: Vec<String> },
}

const INIT_TEMPLATE: &str = r#"# Dsbxfile — build a sandboxed image with `keg build -f Dsbxfile -t myapp:1`.
# A Dsbxfile declares the workload (identity) + the capabilities it needs.
# The image name comes from `keg build -t` (a tag names the image in the
# store/registry, not the build). Deployment choices (resource caps, host-path
# sharing, lockdown level) are `keg run` flags, not baked into the image.
# Private-tmp + process-hiding are applied by default. ${BUNDLE}/${MODEL_CACHE}
# are expanded by `keg run`.

# Identity:
# FROM mybase:1                  # reuse a base image's layers
# COPY ./app app                 # bring host files into the image
# RUN  ./setup.sh                # build-time setup (jailed under dsbx)
WORKDIR /
ENV PATH=/usr/bin:/bin
CMD ["/bin/echo", "hello from keg"]

# Capabilities the workload needs (secure default is off; keg run can override):
# GPU                            # Metal access (GPU-accelerated workloads)
# NETWORK                        # allow outbound network
# PORT 443                       # ...or only specific outbound ports
# EXEC                           # allow spawning other binaries (e.g. a shell)

# Exclude paths from the image with a .dsbxignore file (glob patterns, one per line).
# Deploy-time: keg run -v PATH[:ro]  --memory N --cpus P  --strict
"#;

fn inspect(name: &str) -> Result<()> {
    if let Some(inst) = instance::get(name) {
        let (st, pid) = instance::status(name);
        println!("container {}", inst.name);
        println!("  image   {}", inst.image);
        println!("  status  {st} (pid {pid})");
        println!("  bundle  {}", inst.bundle.display());
        return Ok(());
    }
    let (layout, digest) = runtime::resolve_image(name)?;
    println!("image {name}");
    println!("  manifest {digest}");
    if let Some(c) = image::read_effective_file(&layout, &digest, "config.json")? {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&c) {
            if let Some(ann) = v["annotations"].as_object() {
                for (k, val) in ann.iter().filter(|(k, _)| !k.starts_with("org.dsbx")) {
                    println!("  label {k} = {}", val.as_str().unwrap_or(""));
                }
            }
        }
    }
    if let Some(p) = image::read_effective_file(&layout, &digest, "policy.toml")? {
        println!("  policy:");
        for line in String::from_utf8_lossy(&p).lines() {
            println!("    {line}");
        }
    } else {
        println!("  (OCI config.json bundle, no native policy)");
    }
    Ok(())
}

/// Parse a `NAME:path` container location.
fn split_loc(s: &str) -> Option<(String, String)> {
    let (n, p) = s.split_once(':')?;
    if n.is_empty() || p.is_empty() || n.contains('/') {
        return None;
    }
    Some((n.to_string(), p.to_string()))
}

fn copy_tree(from: &std::path::Path, to: &std::path::Path) -> Result<()> {
    if from.is_dir() {
        std::fs::create_dir_all(to)?;
        for e in std::fs::read_dir(from)? {
            let e = e?;
            copy_tree(&e.path(), &to.join(e.file_name()))?;
        }
    } else {
        if let Some(p) = to.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::copy(from, to)?;
    }
    Ok(())
}

/// Copy between host and a container's bundle (exactly one side is NAME:path).
fn cp(src: &str, dst: &str) -> Result<()> {
    let resolve = |name: &str, rel: &str| -> Result<PathBuf> {
        let inst = instance::get(name).with_context(|| format!("no such container: {name}"))?;
        Ok(inst.bundle.join(rel.trim_start_matches('/')))
    };
    let (from, to) = match (split_loc(src), split_loc(dst)) {
        (Some((n, p)), None) => (resolve(&n, &p)?, PathBuf::from(dst)),
        (None, Some((n, p))) => (PathBuf::from(src), resolve(&n, &p)?),
        _ => anyhow::bail!("exactly one of <src>/<dst> must be NAME:path"),
    };
    copy_tree(&from, &to)?;
    println!("copied {} -> {}", from.display(), to.display());
    Ok(())
}

/// Default compose file: prefer keg-compose.yml, fall back to keg-compose.yaml.
fn compose_default_file() -> PathBuf {
    let yaml = PathBuf::from("keg-compose.yaml");
    if !PathBuf::from("keg-compose.yml").exists() && yaml.exists() {
        yaml
    } else {
        PathBuf::from("keg-compose.yml")
    }
}

fn short_id() -> String {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("keg-{:x}", (n as u64) & 0xffffff)
}

fn build(
    bundle: Option<PathBuf>,
    file: Option<PathBuf>,
    output: Option<PathBuf>,
    tag: Option<String>,
    build_arg: Vec<String>,
    no_sandbox_build: bool,
    no_cache: bool,
) -> Result<()> {
    // Plain bundle-dir build (no Dsbxfile, no cache/FROM).
    let Some(f) = file else {
        let b = bundle.context("provide a <bundle> dir or --file <Dsbxfile>")?;
        let tag = tag.unwrap_or_else(keg::builder::default_tag);
        let keep = output.is_some();
        let layout = output.unwrap_or_else(|| {
            std::env::temp_dir().join(format!("keg-out-{}", std::process::id()))
        });
        let digest = image::build(&b, &layout, &tag)?;
        store::add(&tag, &layout)?;
        if !keep {
            let _ = std::fs::remove_dir_all(&layout);
        }
        println!("built {tag} (stored)\n  manifest {digest}");
        return Ok(());
    };

    let mut overrides = std::collections::BTreeMap::new();
    for a in &build_arg {
        let (k, v) = a
            .split_once('=')
            .with_context(|| format!("--build-arg must be KEY=VALUE: {a}"))?;
        overrides.insert(k.to_string(), v.to_string());
    }
    let built = keg::builder::build_dsbxfile(
        &f,
        output.as_deref(),
        tag.as_deref(),
        &overrides,
        no_sandbox_build,
        no_cache,
    )?;
    let state = if built.cached { "cached" } else { "stored" };
    println!("built {} ({state})\n  manifest {}", built.tag, built.digest);
    Ok(())
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Build {
            bundle,
            file,
            output,
            tag,
            build_arg,
            no_sandbox_build,
            no_cache,
        } => build(
            bundle,
            file,
            output,
            tag,
            build_arg,
            no_sandbox_build,
            no_cache,
        )?,
        Cmd::Config {
            default_registry,
            insecure_registry,
        } => {
            let mut cfg = config::load();
            let changed = default_registry.is_some() || !insecure_registry.is_empty();
            if let Some(r) = default_registry {
                cfg.default_registry = Some(r);
            }
            for host in &insecure_registry {
                cfg.set_insecure(host);
            }
            if changed {
                config::save(&cfg)?;
            }
            print!("{cfg}");
        }
        Cmd::Compose {
            file,
            profiles,
            action,
        } => {
            let file = file.unwrap_or_else(compose_default_file);
            let mut active = profiles;
            if let Ok(env) = std::env::var("COMPOSE_PROFILES") {
                active.extend(
                    env.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                );
            }
            match action {
                ComposeCmd::Up { no_cache, services } => {
                    keg::compose::up(&file, &services, no_cache, &active)?
                }
                ComposeCmd::Down { remove_orphans } => keg::compose::down(&file, remove_orphans)?,
                ComposeCmd::Build { no_cache, services } => {
                    keg::compose::build(&file, &services, no_cache)?
                }
                ComposeCmd::Config => keg::compose::config(&file)?,
                ComposeCmd::Ps => keg::compose::ps(&file)?,
                ComposeCmd::Logs { services } => keg::compose::logs(&file, &services)?,
                ComposeCmd::Exec { service, command } => {
                    keg::compose::exec(&file, &service, &command)?
                }
                ComposeCmd::Run {
                    no_cache,
                    service,
                    command,
                } => keg::compose::run(&file, &service, &command, no_cache)?,
                ComposeCmd::Restart { services } => keg::compose::restart(&file, &services)?,
                ComposeCmd::Start { services } => keg::compose::restart(&file, &services)?,
                ComposeCmd::Stop { services } => keg::compose::signal(&file, &services, "TERM")?,
                ComposeCmd::Kill { signal, services } => {
                    keg::compose::signal(&file, &services, &signal)?
                }
                ComposeCmd::Rm { services } => keg::compose::rm(&file, &services)?,
            }
        }
        Cmd::Init { path } => {
            if path.exists() {
                anyhow::bail!("{} already exists", path.display());
            }
            std::fs::write(&path, INIT_TEMPLATE)?;
            println!("wrote {}", path.display());
        }
        Cmd::Inspect { name } => inspect(&name)?,
        Cmd::Images => {
            let imgs = store::list();
            if imgs.is_empty() {
                println!("no images");
            } else {
                println!("{:<34} {:<19} SIZE", "IMAGE", "DIGEST");
                for i in imgs {
                    let short = i.digest.strip_prefix("sha256:").unwrap_or(&i.digest);
                    println!(
                        "{:<34} {:<19} {}",
                        i.reference,
                        &short[..short.len().min(16)],
                        runtime::human(i.size)
                    );
                }
            }
        }
        Cmd::Rmi { reference } => {
            if store::remove(&reference)? {
                println!("removed {reference}");
            } else {
                anyhow::bail!("no such image: {reference}");
            }
        }
        Cmd::Pull { reference, output } => {
            let keep = output.is_some();
            let layout = output.unwrap_or_else(|| {
                std::env::temp_dir().join(format!("keg-pull-{}", std::process::id()))
            });
            runtime::pull(&reference, &layout)?;
            store::add(&reference, &layout)?;
            if !keep {
                let _ = std::fs::remove_dir_all(&layout);
            }
            println!("stored {reference}");
        }
        Cmd::Push { image, reference } => {
            let target = match reference {
                Some(r) => r,
                None => {
                    let reg = config::load().default_registry.context(
                        "no target given and no default registry set (keg config --registry ...)",
                    )?;
                    config::expand_target(&reg, &image)
                }
            };
            runtime::push(&image, &target)?;
        }
        Cmd::Login { user } => {
            use std::io::BufRead;
            eprint!("token: ");
            let mut token = String::new();
            std::io::stdin().lock().read_line(&mut token)?;
            let token = token.trim();
            if token.is_empty() {
                anyhow::bail!("no token provided on stdin");
            }
            runtime::login(&user, token)?;
            println!("saved credentials for {user}");
        }
        Cmd::Tag { src, dst } => {
            if store::tag(&src, &dst)? {
                println!("tagged {dst}");
            } else {
                anyhow::bail!("no such image: {src}");
            }
        }
        Cmd::Save { image, output } => {
            runtime::save_image(&image, &output)?;
            println!("saved {image} -> {}", output.display());
        }
        Cmd::Load { input } => {
            let r = runtime::load_image(&input)?;
            println!("loaded {r}");
        }
        Cmd::Prune => {
            store::prune();
            println!("pruned");
        }
        Cmd::Unpack { layout, output } => {
            image::load(&layout, &output)?;
            println!("unpacked into {}", output.display());
        }
        Cmd::Run {
            detach,
            name,
            env,
            volume,
            memory,
            cpus,
            network,
            port,
            gpu,
            strict,
            show_procs,
            restart,
            image,
            command,
        } => {
            let mut mounts = Vec::new();
            let mut mounts_ro = Vec::new();
            for v in volume {
                if let Some(p) = v.strip_suffix(":ro") {
                    mounts_ro.push(p.to_string());
                } else if let Some(p) = v.strip_suffix(":rw") {
                    mounts.push(p.to_string());
                } else {
                    mounts.push(v);
                }
            }
            let opts = RunOpts {
                env,
                mounts,
                mounts_ro,
                command,
                memory,
                cpus,
                network,
                ports: port,
                gpu,
                strict,
                show_procs,
                restart,
                // `keg run` keeps the invoking user; per-sandbox uids are an orchestrator
                // concern, and nothing here hands out the addresses one would be derived from.
                uid: None,
                gid: None,
                // Unmanaged: reserving ports only means something once each sandbox has its
                // own address. Here they share the host's, so declaring this managed would
                // deny every bind and stop the service from listening at all.
                listen_ports: None,
                listen_self: false,
            };
            if detach {
                let nm = name.unwrap_or_else(short_id);
                let inst = instance::create(&nm, &image, &opts)?;
                println!("{}", inst.name);
            } else {
                runtime::run_image(&image, &opts)?;
            }
        }
        Cmd::Ps { all } => {
            let mut rows: Vec<(String, String, String, String)> = Vec::new();
            for i in instance::list() {
                let (st, pid) = instance::status(&i.name);
                if all || st == "running" {
                    rows.push((i.name, i.image, st, pid));
                }
            }
            if rows.is_empty() {
                println!("no containers");
            } else {
                println!("{:<18} {:<30} {:<10} PID", "NAME", "IMAGE", "STATUS");
                for (n, img, st, pid) in rows {
                    println!("{n:<18} {img:<30} {st:<10} {pid}");
                }
            }
        }
        Cmd::Logs { name, stderr } => {
            let rest = if stderr {
                vec!["--stderr".to_string()]
            } else {
                vec![]
            };
            instance::forward(&name, "logs", &rest)?;
        }
        Cmd::Top { name } => instance::forward(&name, "ps", &[])?,
        Cmd::Events { name, interval } => instance::forward(
            &name,
            "events",
            &["--interval".into(), interval.to_string()],
        )?,
        Cmd::Cp { src, dst } => cp(&src, &dst)?,
        Cmd::Df => {
            let imgs = store::list();
            let bytes = store::disk_bytes();
            println!("images:     {}", imgs.len());
            println!("containers: {}", instance::list().len());
            println!("store size: {}", runtime::human(bytes));
        }
        Cmd::Version => {
            println!("keg {}", env!("CARGO_PKG_VERSION"));
            let dsbx = runtime::locate_dsbx();
            match std::process::Command::new(&dsbx).arg("--version").output() {
                Ok(o) if o.status.success() => {
                    print!("{}", String::from_utf8_lossy(&o.stdout));
                }
                _ => println!("dsbx (at {})", dsbx.display()),
            }
        }
        Cmd::Stop { name } => instance::forward(&name, "kill", &["TERM".into()])?,
        Cmd::Kill { name, signal } => instance::forward(&name, "kill", &[signal])?,
        Cmd::Exec { name, command } => instance::forward(&name, "exec", &command)?,
        Cmd::Stats { name } => instance::forward(&name, "stats", &[])?,
        Cmd::Restart { name } => {
            instance::restart(&name)?;
            println!("restarted {name}");
        }
        Cmd::Rm { name, force } => {
            instance::remove(&name, force)?;
            println!("removed {name}");
        }
    }
    Ok(())
}
