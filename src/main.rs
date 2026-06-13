//! dsbx — a per-process sandbox + resource supervisor for stock macOS.
//!
//! Composes documented public interfaces: Seatbelt (sandbox_init) for isolation,
//! setrlimit + QoS for hard limits, and a polling monitor for the soft memory /
//! CPU ceilings that macOS has no public hard cap for.

mod monitor;
mod policy;
mod sandbox;
mod spawn;
mod sys;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use policy::Policy;
use std::path::PathBuf;
use std::process::exit;

#[derive(Parser)]
#[command(name = "dsbx", about = "Per-process sandbox + resource supervisor for macOS")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a command under the given policy.
    Run {
        /// Path to a TOML policy file.
        #[arg(short, long)]
        policy: PathBuf,
    },
    /// Print the generated SBPL profile for a policy and exit (no exec).
    Profile {
        #[arg(short, long)]
        policy: PathBuf,
    },
}

fn main() {
    if let Err(e) = real_main() {
        eprintln!("dsbx: {e:#}");
        exit(1);
    }
}

fn real_main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Run { policy } => {
            let pol = load_policy(&policy)?;
            warn_if_not_root(&pol);
            let pid = spawn::spawn(&pol).context("spawning child")?;
            let code = monitor::supervise(pid, &pol.limits);
            exit(code);
        }
        Cmd::Profile { policy } => {
            let pol = load_policy(&policy)?;
            let path = std::path::Path::new(&pol.command);
            println!("{}", sandbox::build_profile(&pol.isolation, path));
            Ok(())
        }
    }
}

fn load_policy(path: &PathBuf) -> Result<Policy> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading policy {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parsing policy {}", path.display()))
}

fn warn_if_not_root(pol: &Policy) {
    let needs_root = pol.isolation.uid.is_some()
        || pol.isolation.gid.is_some()
        || pol.isolation.chroot.is_some();
    if needs_root && unsafe { libc::geteuid() } != 0 {
        eprintln!("[dsbx] warning: uid/gid/chroot set but not running as root; setup will fail");
    }
}
