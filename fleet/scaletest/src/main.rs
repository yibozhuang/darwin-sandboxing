// SPDX-License-Identifier: MIT

//! fleet-scaletest — a control-plane scale + soak test.
//!
//! It stands up an HA (3-node Raft) control plane, ramps thousands of mock fleet-agents
//! into it, deploys apps across them, and runs day-2 operations (drain, scale, node
//! churn, liveness) — verifying at each step that the control plane keeps scheduling
//! and the agents keep reconciling. The runtime is mocked, so "running an app" is a
//! no-op; we assert on placement + reported status, not real processes.
//!
//! Agents run in-process as poll-only fleet-agents (real reconcile loops, no per-agent
//! watch thread) so one machine can simulate a large fleet. The control plane runs as
//! real `fleet server` processes, so we exercise the actual binary + Raft.

mod client;
mod corpus;
mod cp;
mod fleet_bin;
mod sim;
mod verify;

use anyhow::Result;
use clap::Parser;
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(about = "Scale + soak test for the fleet control plane")]
struct Args {
    /// How many mock nodes (agents) to ramp in.
    #[arg(long, default_value = "5000")]
    nodes: usize,
    /// How many Apps to deploy.
    #[arg(long, default_value = "50")]
    apps: usize,
    /// Replicas per App.
    #[arg(long, default_value = "20")]
    replicas: u32,
    /// Control-plane voters (Raft write quorum). 1 = single node, 3 = HA. Keep small.
    #[arg(long, default_value = "3")]
    cp_nodes: usize,
    /// Extra non-voting learner replicas — agents spread their read load across these
    /// (and the voters), so the leader isn't the sole read endpoint.
    #[arg(long, default_value = "0")]
    cp_learners: usize,
    /// Agents to start per ramp batch.
    #[arg(long, default_value = "250")]
    ramp_batch: usize,
    /// Pause between ramp batches (ms).
    #[arg(long, default_value = "150")]
    ramp_delay_ms: u64,
    /// Agent reconcile/heartbeat interval (seconds).
    #[arg(long, default_value = "3")]
    resync: u64,
    /// Fraction of nodes to drain in the drain operation (percent).
    #[arg(long, default_value = "10")]
    drain_pct: usize,
    /// Fraction of nodes to kill+recover in the churn operation (percent).
    #[arg(long, default_value = "10")]
    churn_pct: usize,
    /// Path to the `fleet` binary (default: next to this binary, else target/*/fleet).
    #[arg(long)]
    fleet_bin: Option<std::path::PathBuf>,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .without_time()
        .init();

    let args = Args::parse();
    // Thousands of in-process agents share this process's env, so they all resolve the
    // SAME volume root. Pin it to an isolated scratch dir (unless the caller set one) so
    // the simulated agents' volume GC can never touch a developer's real
    // ~/.fleet/volumes (their store holds only synthetic apps, which would judge real
    // marked dirs orphaned).
    if std::env::var_os("FLEET_VOLUME_ROOT").is_none() {
        let scratch =
            std::env::temp_dir().join(format!("fleet-scaletest-vols-{}", std::process::id()));
        std::env::set_var("FLEET_VOLUME_ROOT", &scratch);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        // plenty of blocking threads: each agent's HTTP calls run on this pool
        .max_blocking_threads(2048)
        .build()?;
    rt.block_on(run(args))
}

fn hr(title: &str) {
    println!("\n\x1b[1m== {title} ==\x1b[0m");
}

async fn run(args: Args) -> Result<()> {
    let bin = fleet_bin::locate(args.fleet_bin.clone())?;
    println!("fleet binary: {}", bin.display());
    println!(
        "target: {} nodes, {} apps x {} replicas = {} sandboxes, {}-node control plane",
        args.nodes,
        args.apps,
        args.replicas,
        args.apps as u32 * args.replicas,
        args.cp_nodes
    );

    // -- phase 1: HA control plane -------------------------------------------------
    hr("phase 1: bootstrap control plane");
    let t = Instant::now();
    let cluster = cp::Cluster::start(&bin, args.cp_nodes, args.cp_learners).await?;
    let cp = cluster.leader().to_string();
    println!(
        "control plane up ({} voters + {} learners) at {cp} in {:?}",
        args.cp_nodes,
        args.cp_learners,
        t.elapsed()
    );
    client::wait_metric(&cp, "fleet_nodes", 0.0, Duration::from_secs(5)).await; // reachable

    // -- phase 2: ramp agents ------------------------------------------------------
    hr("phase 2: ramp agents");
    let t = Instant::now();
    let mut fleet = sim::Fleet::new(&cp, cluster.read_urls(), args.resync);
    fleet
        .ramp(
            args.nodes,
            args.ramp_batch,
            Duration::from_millis(args.ramp_delay_ms),
        )
        .await;
    let ready = client::wait_ready_nodes(&cp, args.nodes, Duration::from_secs(180)).await;
    println!("{ready}/{} nodes ready in {:?}", args.nodes, t.elapsed());
    anyhow::ensure!(
        ready >= args.nodes * 99 / 100,
        "control plane did not register the fleet"
    );

    // -- phase 3: deploy apps ------------------------------------------------------
    hr("phase 3: deploy apps");
    let t = Instant::now();
    let want = args.apps as u32 * args.replicas;
    client::deploy_apps(&cp, args.apps, args.replicas)?;
    let placed = client::wait_placed(&cp, want, Duration::from_secs(400)).await;
    println!(
        "{placed}/{want} replicas placed + running in {:?}",
        t.elapsed()
    );
    anyhow::ensure!(placed >= want, "not all replicas were scheduled");

    // One object of every kind, so the recovery drills below are checked against the whole
    // data model rather than the two kinds the ramp happens to produce.
    let seeded = corpus::seed(&cp).await?;
    println!("seeded a {seeded}-object fidelity corpus (one of every kind)");
    client::snapshot(&cp).await;

    // -- phase 4: day-2 operations -------------------------------------------------
    hr("phase 4: operations");
    ops_drain(&cp, &args).await?;
    ops_scale(&cp, &args).await?;
    ops_churn(&cp, &mut fleet, &args).await?;

    // -- phase 5: disaster recovery ------------------------------------------------
    let cluster = phase_restore_drill(&bin, cluster, &mut fleet, &args).await?;

    // -- phase 6: migration --------------------------------------------------------
    let cluster = phase_migration(&bin, cluster, &mut fleet, &args).await?;
    let cp = cluster.leader().to_string();

    // -- report --------------------------------------------------------------------
    hr("summary");
    client::snapshot(&cp).await;
    println!(
        "\n\x1b[1;32mPASS\x1b[0m — control plane scaled to {} nodes and stayed consistent.",
        ready
    );
    drop(cluster); // stops the control-plane processes
    Ok(())
}

/// **Disaster recovery**: snapshot the cluster, destroy every control plane, stand up a
/// brand-new one on different ports and directories, restore, and confirm the agents
/// reconnect and the scheduler resumes.
///
/// This is the phase that proves the claim in `docs/secrets.md`: a snapshot is portable
/// across a total control-plane rebuild. It matters that the new cluster shares *nothing*
/// with the old — no ports, no data dirs, no Raft membership — because the risk being
/// tested is exactly that something in a snapshot is bound to the cluster that produced it.
async fn phase_restore_drill(
    bin: &std::path::Path,
    old: cp::Cluster,
    fleet: &mut sim::Fleet,
    args: &Args,
) -> Result<cp::Cluster> {
    hr("phase 5: disaster recovery (snapshot -> destroy -> restore)");
    let old_cp = old.leader().to_string();

    let t = Instant::now();
    let snapshot = client::take_snapshot(&old_cp)?;
    let before = client::census(&snapshot)?;
    println!(
        "snapshot: {} bytes, {:?} in {:?}",
        snapshot.len(),
        before,
        t.elapsed()
    );
    anyhow::ensure!(
        before.get("App").copied().unwrap_or(0) >= args.apps,
        "the snapshot is missing Apps; there is nothing to prove by restoring it"
    );

    // Total loss of the control plane. Agents keep running — they are what the restored
    // cluster has to re-adopt.
    println!(
        "destroying the control plane ({} members)...",
        args.cp_nodes
    );
    old.destroy();

    let t = Instant::now();
    let fresh = cp::Cluster::start(bin, args.cp_nodes, args.cp_learners).await?;
    let new_cp = fresh.leader().to_string();
    anyhow::ensure!(
        new_cp != old_cp,
        "the drill is meaningless if the new cluster reuses the old address"
    );
    println!(
        "fresh control plane at {new_cp} (was {old_cp}) in {:?}",
        t.elapsed()
    );

    let t = Instant::now();
    let out = client::restore_via_cli(bin, &new_cp, &snapshot, false)?;
    println!("  fleet restore: {out} in {:?}", t.elapsed());
    anyhow::ensure!(
        corpus::await_kind(&new_cp, corpus::CUSTOM_PLURAL).await,
        "the rebuilt cluster never registered the custom kind"
    );

    // Object for object, field by field — not a per-kind count. A count is satisfied by
    // any object of the right kind, so it cannot see a spec that came back mutated, and it
    // reads one object silently replacing another as a pass. Nodes are compared here
    // (unlike the migration phase): this cluster is a rebuild of the one the snapshot came
    // from, so its node records are supposed to return.
    let after = client::take_snapshot(&new_cp)?;
    let report = verify::compare(&snapshot, &after, &[])?;
    verify::print(&report);
    anyhow::ensure!(
        report.ok(),
        "the restore lost data: {} finding(s)",
        report.findings.len()
    );

    // The agents are still running against the OLD address; point them at the new one and
    // confirm the cluster re-forms — nodes re-register, and the scheduler places again.
    fleet.repoint(&new_cp, fresh.read_urls()).await;
    let ready = client::wait_ready_nodes(&new_cp, args.nodes, Duration::from_secs(180)).await;
    println!("{ready}/{} agents re-registered", args.nodes);
    anyhow::ensure!(
        ready >= args.nodes * 99 / 100,
        "agents did not re-register with the restored control plane"
    );

    let want = args.apps as u32 * args.replicas;
    let placed = client::wait_placed(&new_cp, want, Duration::from_secs(400)).await;
    println!("{placed}/{want} replicas placed again in {:?}", t.elapsed());
    anyhow::ensure!(
        placed >= want,
        "the restored control plane did not resume scheduling"
    );
    Ok(fresh)
}

/// **Migration**: move one cluster's resources onto a second, independent cluster that is
/// already running with its own nodes, then retire the source.
///
/// This runs in the opposite order from the recovery drill above, and that is the point.
/// Disaster recovery destroys first and restores into the wreckage because it has no
/// choice. A migration verifies first and destroys last — so the source is still serving
/// while the target fills up, which is also the only way to check that filling the target
/// does not disturb the source.
///
/// The check is object-for-object and field-by-field (see `verify`), not a per-kind count:
/// a count is satisfied by any object of the right kind, so it cannot see a spec that came
/// back mutated or a status field that was dropped.
async fn phase_migration(
    bin: &std::path::Path,
    source: cp::Cluster,
    fleet: &mut sim::Fleet,
    args: &Args,
) -> Result<cp::Cluster> {
    hr("phase 6: migration (live source -> fresh cluster with its own nodes)");
    let source_cp = source.leader().to_string();

    // Snapshot while the source is whole — before the agents leave, so the corpus is
    // captured with everything the running cluster had.
    let t = Instant::now();
    let snapshot = client::take_snapshot(&source_cp)?;
    verify::excluded_kinds_absent(&snapshot)?;
    println!(
        "snapshot: {} bytes, {:?} in {:?}",
        snapshot.len(),
        client::census(&snapshot)?,
        t.elapsed()
    );

    // The target: a second cluster sharing nothing with the source, and — unlike the
    // recovery drill — one that already has its own fleet before any data arrives. That is
    // what makes this a migration rather than a rebuild, and it is why the snapshot's Node
    // objects must not be replayed into it.
    let t = Instant::now();
    let target = cp::Cluster::start(bin, args.cp_nodes, args.cp_learners).await?;
    let target_cp = target.leader().to_string();
    anyhow::ensure!(
        target_cp != source_cp,
        "the drill is meaningless if the target reuses the source's address"
    );
    fleet.repoint(&target_cp, target.read_urls()).await;
    let ready = client::wait_ready_nodes(&target_cp, args.nodes, Duration::from_secs(180)).await;
    println!(
        "target cluster at {target_cp} with {ready}/{} of its own nodes in {:?}",
        args.nodes,
        t.elapsed()
    );
    anyhow::ensure!(
        ready >= args.nodes * 99 / 100,
        "the target cluster never got its own fleet, so there is nothing to migrate onto"
    );

    // Migrate, through the real CLI.
    let t = Instant::now();
    let out = client::restore_via_cli(bin, &target_cp, &snapshot, true)?;
    println!("  fleet restore --migrate: {out} in {:?}", t.elapsed());
    anyhow::ensure!(
        corpus::await_kind(&target_cp, corpus::CUSTOM_PLURAL).await,
        "the target never registered the custom kind, so its instances cannot have landed"
    );

    // The verification the whole phase exists for.
    let migrated = client::take_snapshot(&target_cp)?;
    let report = verify::compare(&snapshot, &migrated, &["Node"])?;
    verify::print(&report);
    anyhow::ensure!(
        report.ok(),
        "the migration lost data: {} finding(s)",
        report.findings.len()
    );

    // The source must be untouched by all of that. Its App placements and Node status have
    // moved on (the agents left), which is why those are exempt — everything else must be
    // exactly as it was.
    let after = client::take_snapshot(&source_cp)?;
    let undisturbed = verify::compare(&snapshot, &after, &["Node"])?;
    anyhow::ensure!(
        undisturbed.ok(),
        "migrating changed the SOURCE cluster: {} finding(s), first: {}",
        undisturbed.findings.len(),
        undisturbed.findings[0]
    );
    println!("  source cluster still serving and unchanged");

    // The workloads have to actually run on the target, not merely exist as objects.
    let want = args.apps as u32 * args.replicas;
    let placed = client::wait_placed(&target_cp, want, Duration::from_secs(400)).await;
    println!("  {placed}/{want} replicas running on the target");
    anyhow::ensure!(
        placed >= want,
        "the target did not schedule the migrated apps"
    );

    // Only now is the source retired — the cutover a migration actually is.
    println!("retiring the source cluster");
    source.destroy();
    Ok(target)
}

/// Drain a fraction of nodes and verify their replicas reschedule elsewhere.
async fn ops_drain(cp: &str, args: &Args) -> Result<()> {
    let n = (args.nodes * args.drain_pct / 100).max(1);
    println!("draining {n} nodes...");
    let t = Instant::now();
    let want = args.apps as u32 * args.replicas;
    for i in 0..n {
        client::set_node_flags(cp, &sim::node_name(i), true, true)?; // cordon + drain
    }
    // all replicas should still be placed (moved onto the remaining nodes)
    let placed = client::wait_placed(cp, want, Duration::from_secs(300)).await;
    println!(
        "  {placed}/{want} replicas rescheduled off drained nodes in {:?}",
        t.elapsed()
    );
    anyhow::ensure!(
        placed >= want,
        "replicas did not fully reschedule after drain"
    );
    for i in 0..n {
        client::set_node_flags(cp, &sim::node_name(i), false, false)?; // uncordon
    }
    println!("  uncordoned {n} nodes");
    Ok(())
}

/// Scale apps up then down and verify the control plane converges.
async fn ops_scale(cp: &str, args: &Args) -> Result<()> {
    let bumped = args.replicas + 10;
    println!(
        "scaling all apps {} -> {} replicas...",
        args.replicas, bumped
    );
    let t = Instant::now();
    client::scale_all(cp, args.apps, bumped)?;
    let want = args.apps as u32 * bumped;
    let placed = client::wait_placed(cp, want, Duration::from_secs(300)).await;
    println!("  {placed}/{want} after scale-up in {:?}", t.elapsed());
    anyhow::ensure!(placed >= want, "scale-up did not converge");

    client::scale_all(cp, args.apps, args.replicas)?;
    let want = args.apps as u32 * args.replicas;
    let placed = client::wait_placed(cp, want, Duration::from_secs(300)).await;
    println!("  {placed}/{want} after scale-down");
    anyhow::ensure!(placed <= want, "scale-down did not converge");
    Ok(())
}

/// Kill a fraction of agents (node failure), verify the control plane marks them
/// NotReady and reschedules their work, then bring them back.
async fn ops_churn(cp: &str, fleet: &mut sim::Fleet, args: &Args) -> Result<()> {
    let n = (args.nodes * args.churn_pct / 100).max(1);
    println!("killing {n} agents (simulated node failure)...");
    let t = Instant::now();
    fleet.kill(n);
    // the control plane should notice (lease timeout) + drop them from ready
    let target = args.nodes - n;
    let ready = client::wait_ready_at_most(cp, target, Duration::from_secs(60)).await;
    println!(
        "  control plane saw {ready} ready after failure (expected ~{target}) in {:?}",
        t.elapsed()
    );
    // work reschedules onto survivors
    let want = args.apps as u32 * args.replicas;
    let placed = client::wait_placed(cp, want, Duration::from_secs(300)).await;
    println!("  {placed}/{want} replicas rescheduled onto survivors");
    anyhow::ensure!(placed >= want, "work did not reschedule after node failure");

    println!("recovering {n} agents...");
    fleet.recover(n).await;
    // Wait for the *entire* fleet to come back before ending — a recovered agent can take
    // up to a resync interval to send its first heartbeat, so give it real time.
    let ready = client::wait_ready_nodes(cp, args.nodes, Duration::from_secs(300)).await;
    println!(
        "  {ready}/{} nodes ready after recovery in {:?}",
        args.nodes,
        t.elapsed()
    );
    anyhow::ensure!(
        ready >= args.nodes,
        "fleet did not fully recover ({ready}/{})",
        args.nodes
    );
    Ok(())
}
