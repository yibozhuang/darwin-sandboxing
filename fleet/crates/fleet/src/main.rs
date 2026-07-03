//! fleet — the single orchestrator binary. One binary, several modes: `server`
//! (control plane), and later `agent` (node) and client subcommands. Local dev and
//! a datacenter run the same binary; only flags differ.

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::sync::Arc;

mod client;
use client::{parse_manifest, Client};

#[derive(Parser)]
#[command(name = "fleet", about = "Orchestrator for darwin sandboxes")]
struct Cli {
    /// Control-plane API address for client commands (or $FLEET_SERVER).
    #[arg(long, global = true, env = "FLEET_SERVER", default_value = "http://127.0.0.1:7070")]
    server: String,
    /// Namespace for client commands.
    #[arg(short, long, global = true, default_value = "default")]
    namespace: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the control plane (apiserver). P0: in-memory store; Raft lands in P2.
    Server {
        /// Address to serve the API on.
        #[arg(long, default_value = "127.0.0.1:7070")]
        listen: String,
        /// Persist state to this directory (durable across restarts). Omit for an
        /// ephemeral in-memory control plane.
        #[arg(long)]
        data_dir: Option<std::path::PathBuf>,
        /// Also run a node agent in-process (single-machine dev; P1 vertical slice).
        #[arg(long)]
        agent: bool,
        /// Use the in-memory mock runtime instead of the real keg/dsbx runtime
        /// (for developing the control plane without dsbx).
        #[arg(long)]
        mock_runtime: bool,
    },
    /// Run a node agent that connects to a remote control plane (--server) and runs
    /// this node's sandboxes. A real cluster = one `server` + many `agent`s.
    Agent {
        /// This node's name (default: the machine hostname).
        #[arg(long)]
        node: Option<String>,
        /// Reconcile/poll interval, seconds.
        #[arg(long, default_value = "2")]
        resync: u64,
        /// Use the in-memory mock runtime (no dsbx).
        #[arg(long)]
        mock_runtime: bool,
    },
    /// List resources of a kind (optionally one by name).
    Get {
        kind: String,
        name: Option<String>,
    },
    /// Create or update resources from a YAML/JSON manifest.
    Apply {
        #[arg(short, long)]
        file: std::path::PathBuf,
    },
    /// Show one resource's full detail + its related events.
    Describe { kind: String, name: String },
    /// Delete a resource by kind + name.
    Delete { kind: String, name: String },
    /// Set an App's replica count.
    Scale { app: String, replicas: u32 },
}

/// The machine hostname, or a pid-based fallback.
fn default_node_name() -> String {
    std::process::Command::new("hostname")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("node-{}", std::process::id()))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Server {
            listen,
            data_dir,
            agent,
            mock_runtime,
        } => {
            let store: Arc<dyn fleet_api::Store> = match data_dir {
                Some(dir) => {
                    std::fs::create_dir_all(&dir)?;
                    tracing::info!(dir = %dir.display(), "durable store");
                    Arc::new(fleet_api::MemoryStore::open(dir.join("store.json")))
                }
                None => Arc::new(fleet_api::MemoryStore::new()),
            };
            // The control plane always runs the scheduler (assigns App replicas to nodes).
            tokio::spawn(fleet_server::scheduler::run(
                store.clone(),
                std::time::Duration::from_secs(5),
            ));
            // Allocate CIDRs for networks referenced by Apps.
            tokio::spawn(fleet_server::network::run(
                store.clone(),
                std::time::Duration::from_secs(5),
            ));
            // Sweep expired events (1h TTL) so they stay bounded.
            tokio::spawn(fleet_server::events::sweep(
                store.clone(),
                std::time::Duration::from_secs(3600),
                std::time::Duration::from_secs(300),
            ));
            if agent {
                // Single-machine dev: an in-process agent for a node named "local".
                let mut node = fleet_api::Object::new("Node", "local");
                node.status = serde_json::json!({
                    "ready": true, "sandbox_count": 0, "heartbeat": fleet_agent::now_secs(),
                });
                let _ = store.create(node).await;
                let rt: Arc<dyn fleet_agent::Runtime> = if mock_runtime {
                    Arc::new(fleet_agent::MockRuntime::default())
                } else {
                    Arc::new(fleet_agent::KegRuntime)
                };
                tokio::spawn(fleet_agent::run(
                    store.clone(),
                    rt,
                    "local".to_string(),
                    std::time::Duration::from_secs(2),
                ));
            }
            fleet_server::serve(&listen, store).await?;
        }
        Cmd::Agent {
            node,
            resync,
            mock_runtime,
        } => {
            let name = node.unwrap_or_else(default_node_name);
            fleet_agent::register_node(&cli.server, &name)?;
            let store: Arc<dyn fleet_api::Store> =
                Arc::new(fleet_agent::RemoteStore::new(&cli.server));
            let rt: Arc<dyn fleet_agent::Runtime> = if mock_runtime {
                Arc::new(fleet_agent::MockRuntime::default())
            } else {
                Arc::new(fleet_agent::KegRuntime)
            };
            tracing::info!(node = %name, server = %cli.server, "node agent starting");
            fleet_agent::run(store, rt, name, std::time::Duration::from_secs(resync)).await;
        }
        // Client commands (synchronous REST over the apiserver).
        Cmd::Get { kind, name } => {
            Client::new(&cli.server).get(&kind, name.as_deref(), &cli.namespace)?
        }
        Cmd::Apply { file } => {
            let text = std::fs::read_to_string(&file)
                .map_err(|e| anyhow::anyhow!("reading {}: {e}", file.display()))?;
            let mut obj = parse_manifest(&text)?;
            if obj.metadata.namespace == fleet_api::DEFAULT_NAMESPACE && cli.namespace != "default" {
                obj.metadata.namespace = cli.namespace.clone();
            }
            Client::new(&cli.server).apply(obj)?
        }
        Cmd::Describe { kind, name } => {
            Client::new(&cli.server).describe(&kind, &name, &cli.namespace)?
        }
        Cmd::Delete { kind, name } => {
            Client::new(&cli.server).delete(&kind, &name, &cli.namespace)?
        }
        Cmd::Scale { app, replicas } => {
            Client::new(&cli.server).scale(&app, replicas, &cli.namespace)?
        }
    }
    Ok(())
}
