//! keg — a docker-like CLI for sandboxed images on macOS, built on the dsbx
//! runtime. Manages images (build/pull/push/images/rmi) and containers
//! (run/ps/logs/stop/exec/stats/restart/rm). Thin CLI over the `keg` library.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use keg::runtime::RunOpts;
use keg::{buildfile, image, instance, runtime, store};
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
        /// Run Dsbxfile RUN steps directly instead of jailed under dsbx.
        #[arg(long)]
        no_sandbox_build: bool,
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
    /// Push a stored tag or oci-layout to a registry.
    Push { image: String, reference: String },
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
        /// Bind a host path writable into the sandbox (adds allow_write). Repeatable.
        #[arg(short, long)]
        volume: Vec<String>,
        /// Memory cap in bytes.
        #[arg(long)]
        memory: Option<u64>,
        /// CPU cap as percent of one core.
        #[arg(long)]
        cpus: Option<u32>,
        /// Force network on for this run.
        #[arg(long)]
        network: bool,
        /// Force GPU (Metal) on for this run.
        #[arg(long)]
        gpu: bool,
        image: String,
        /// Override the image's command (everything after the image).
        #[arg(trailing_var_arg = true)]
        command: Vec<String>,
    },
    /// List containers (running instances).
    Ps,
    /// Show a container's captured output.
    Logs {
        name: String,
        #[arg(short = 'e', long)]
        stderr: bool,
    },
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
# macOS has no container rootfs; these instructions assemble a bundle + a dsbx
# isolation policy. ${BUNDLE}/${MODEL_CACHE} are expanded by `keg run`.

TAG myapp:1

# COPY ./app app                 # bring host files into the image
# RUN  ./setup.sh                # build-time setup (jailed under dsbx)
CMD ["/bin/echo", "hello from keg"]
ENV PATH=/usr/bin:/bin

# Isolation (all deny-by-default unless listed):
PRIVATETMP
# GPU                            # Metal access (e.g. MLX)
# NETWORK                        # allow network at run time
# WRITE /tmp/myapp               # writable path prefixes
# DENYREAD /tmp                  # hide a shared parent
# LIMIT memory 536870912         # 512 MiB soft cap
# LIMIT cpu 50                   # 50% of one core
# PREFETCH org/model             # fetch a large asset on first run, kept out of the image
# IGNORE *.pyc                   # exclude paths from the image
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
    if let Some(m) = image::extract_file(&layout, &digest, "dsbx-image.json")? {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&m) {
            if let Some(model) = v["model"].as_str() {
                println!("  prefetch {model}");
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
    no_sandbox_build: bool,
) -> Result<()> {
    let (bundle_dir, tag, staging) = if let Some(f) = file {
        let text =
            std::fs::read_to_string(&f).with_context(|| format!("reading {}", f.display()))?;
        let spec = buildfile::parse(&text)?;
        let ctx = f
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        let staging = std::env::temp_dir().join(format!("keg-build-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&staging);
        let dsbx = runtime::locate_dsbx();
        let sandbox = if no_sandbox_build {
            None
        } else {
            Some(dsbx.as_path())
        };
        buildfile::assemble(&spec, &ctx, &staging, sandbox)?;
        let t = tag.unwrap_or(spec.tag);
        (staging.clone(), t, Some(staging))
    } else {
        let b = bundle.context("provide a <bundle> dir or --file <Dsbxfile>")?;
        (b, tag.unwrap_or_else(|| "keg-bundle:latest".into()), None)
    };
    let keep = output.is_some();
    let layout = output
        .unwrap_or_else(|| std::env::temp_dir().join(format!("keg-out-{}", std::process::id())));
    let digest = image::build(&bundle_dir, &layout, &tag)?;
    store::add(&tag, &layout)?;
    if let Some(s) = staging {
        let _ = std::fs::remove_dir_all(s);
    }
    if keep {
        println!(
            "built {tag} (stored)\n  manifest {digest}\n  layout   {}",
            layout.display()
        );
    } else {
        let _ = std::fs::remove_dir_all(&layout);
        println!("built {tag} (stored)\n  manifest {digest}");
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
            no_sandbox_build,
        } => build(bundle, file, output, tag, no_sandbox_build)?,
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
        Cmd::Push { image, reference } => runtime::push(&image, &reference)?,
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
            gpu,
            image,
            command,
        } => {
            let opts = RunOpts {
                env,
                mounts: volume,
                command,
                memory,
                cpus,
                network,
                gpu,
            };
            if detach {
                let nm = name.unwrap_or_else(short_id);
                let inst = instance::create(&nm, &image, &opts)?;
                println!("{}", inst.name);
            } else {
                runtime::run_image(&image, &opts)?;
            }
        }
        Cmd::Ps => {
            let list = instance::list();
            if list.is_empty() {
                println!("no containers");
            } else {
                println!("{:<18} {:<30} {:<10} PID", "NAME", "IMAGE", "STATUS");
                for i in &list {
                    let (st, pid) = instance::status(&i.name);
                    println!("{:<18} {:<30} {:<10} {}", i.name, i.image, st, pid);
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
