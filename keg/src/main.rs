//! keg — a docker-like CLI for sandboxed images on macOS, built on the dsbx
//! runtime. Manages images (build/pull/push/images/rmi) and containers
//! (run/ps/logs/stop/exec/stats/restart/rm). Thin CLI over the `keg` library.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use keg::runtime::RunOpts;
use keg::{buildfile, config, image, instance, runtime, store};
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
        #[arg(long)]
        registry: Option<String>,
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
        /// Deny reads of your host data (/Users, /Volumes); only -v paths + the
        /// image env stay readable.
        #[arg(long)]
        isolated: bool,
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

const INIT_TEMPLATE: &str = r#"# Dsbxfile — build a sandboxed image with `keg build -f Dsbxfile`.
# A Dsbxfile declares the workload (identity) + the capabilities it needs.
# Deployment choices (resource caps, host-path sharing, lockdown level) are
# `keg run` flags, not baked into the image. Private-tmp + process-hiding are
# applied by default. ${BUNDLE}/${MODEL_CACHE} are expanded by `keg run`.

TAG myapp:1

# Identity:
# FROM mybase:1                  # reuse a base image's layers
# COPY ./app app                 # bring host files into the image
# RUN  ./setup.sh                # build-time setup (jailed under dsbx)
WORKDIR /
ENV PATH=/usr/bin:/bin
CMD ["/bin/echo", "hello from keg"]

# Capabilities the workload needs (secure default is off; keg run can override):
# GPU                            # Metal access (e.g. MLX)
# NETWORK                        # allow outbound network
# PORT 443                       # ...or only specific outbound ports
# EXEC                           # allow spawning other binaries (e.g. a shell)

# Exclude paths from the image with a .dsbxignore file (like .dockerignore).
# Deploy-time: keg run -v PATH[:ro]  --isolated  --memory N --cpus P  --strict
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
    if let Some(c) = image::extract_file(&layout, &digest, "config.json")? {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&c) {
            if let Some(ann) = v["annotations"].as_object() {
                for (k, val) in ann.iter().filter(|(k, _)| !k.starts_with("org.dsbx")) {
                    println!("  label {k} = {}", val.as_str().unwrap_or(""));
                }
            }
        }
    }
    if let Some(p) = image::extract_file(&layout, &digest, "policy.toml")? {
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
        let tag = tag.unwrap_or_else(|| "keg-bundle:latest".into());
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

    let text = std::fs::read_to_string(&f).with_context(|| format!("reading {}", f.display()))?;
    // Build args: config defaults, overridden by --build-arg KEY=VAL.
    let mut args = config::load().build_args;
    for a in &build_arg {
        if let Some((k, v)) = a.split_once('=') {
            args.insert(k.to_string(), v.to_string());
        } else {
            anyhow::bail!("--build-arg must be KEY=VALUE: {a}");
        }
    }
    let spec = buildfile::parse(&text, &args)?;
    let ctx = f
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let final_tag = tag.unwrap_or_else(|| spec.tag.clone());

    // Resolve FROM base once (digest feeds both the cache key and the layered build).
    let base = match &spec.from {
        Some(from) => {
            let (src, md) = runtime::resolve_image(from)?;
            let descs =
                image::base_layers(&src, &md).with_context(|| format!("reading base {from}"))?;
            Some((src, descs, md))
        }
        None => None,
    };
    let base_digest = base.as_ref().map(|(_, _, d)| d.as_str()).unwrap_or("");
    // Build args affect the result, so they're part of the cache key.
    let arg_key: String = args.iter().map(|(k, v)| format!("{k}={v};")).collect();
    let cache_key = image::sha256_hex(
        format!("{}{base_digest}{arg_key}", spec.build_key(&text, &ctx)).as_bytes(),
    );

    // Cache hit: re-tag the already-stored image, skipping COPY/RUN/build entirely.
    if !no_cache {
        if let Some(dig) = runtime::build_cache_lookup(&cache_key) {
            if store::tag_digest(&final_tag, &dig)? {
                println!("built {final_tag} (cached)\n  manifest {dig}");
                return Ok(());
            }
        }
    }

    // Miss: assemble (COPY/RUN) + build the layer(s).
    let staging = std::env::temp_dir().join(format!("keg-build-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&staging);
    let dsbx = runtime::locate_dsbx();
    let sandbox = if no_sandbox_build {
        None
    } else {
        Some(dsbx.as_path())
    };
    buildfile::assemble(&spec, &ctx, &staging, sandbox)?;

    let keep = output.is_some();
    let layout = output
        .unwrap_or_else(|| std::env::temp_dir().join(format!("keg-out-{}", std::process::id())));
    let base_descs = if let Some((src, descs, _)) = &base {
        for d in descs {
            image::write_blob(&layout, &image::read_blob(src, &d.digest)?)?;
        }
        descs.clone()
    } else {
        Vec::new()
    };
    let digest = image::build_layered(&staging, &layout, &final_tag, &base_descs)?;
    store::add(&final_tag, &layout)?;
    runtime::build_cache_record(&cache_key, &digest);
    let _ = std::fs::remove_dir_all(&staging);
    if keep {
        println!(
            "built {final_tag} (stored)\n  manifest {digest}\n  layout   {}",
            layout.display()
        );
    } else {
        let _ = std::fs::remove_dir_all(&layout);
        println!("built {final_tag} (stored)\n  manifest {digest}");
    }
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
        Cmd::Config { registry } => {
            let mut cfg = config::load();
            if let Some(r) = registry {
                cfg.registry = Some(r);
                config::save(&cfg)?;
                println!("set registry = {}", cfg.registry.as_deref().unwrap_or(""));
            } else {
                println!(
                    "registry = {}",
                    cfg.registry.as_deref().unwrap_or("(unset)")
                );
                for (k, v) in &cfg.build_args {
                    println!("build_arg {k} = {v}");
                }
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
                    let reg = config::load().registry.context(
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
            isolated,
            memory,
            cpus,
            network,
            port,
            gpu,
            strict,
            show_procs,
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
                isolated,
                strict,
                show_procs,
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
