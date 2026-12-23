// SPDX-License-Identifier: MIT

/**
 * Replicas, derived from App placement maps.
 *
 * There is no Replica object and no per-sandbox object in fleet — an App's placement is
 * one compact `{replica: node}` map in its status, which is what keeps object count tied
 * to apps rather than sandboxes. So a replica view has to be *computed*, and the App list
 * the page already holds is the only input it needs.
 *
 * Two different numbers per replica, and they must never be conflated: `cpu`/`memory` are
 * what its App *reserved* (the scheduler's commitment, often unset), while `usage` is what
 * the sandbox is *measured* to be consuming, injected on read from the agent's heartbeat.
 * A cluster whose Apps declare no resources reserves nothing and can still be flat out.
 *
 * What the API does **not** expose is per-replica readiness: the control plane knows
 * which replicas passed their health check (it is in the in-memory liveness set), but it
 * publishes only a `readyReplicas` count. So a replica here carries its placement, which
 * is certain, and its App's readiness as context — never an invented per-replica verdict.
 */
import type { App } from "./types";
import type { components } from "./schema";

export type SandboxUsage = components["schemas"]["SandboxUsage"];

export interface Replica {
  /** `<app>-<index>`, the name the sandbox runs under. */
  name: string;
  app: string;
  namespace: string;
  /** The node the scheduler placed it on. */
  node: string;
  image: string;
  /** What this one replica reserves. Its App's request, per replica. */
  cpu: number;
  memory: number;
  /**
   * What this replica is measured to be using right now, or `null` when nothing has
   * measured it — an older agent, or a sandbox that is not running. Never read a missing
   * measurement as an idle one.
   */
  usage: SandboxUsage | null;
  /** Its App's readiness, for context — not a claim about this replica. */
  appReady: number;
  appDesired: number;
}

/** The index in `<app>-<n>`, so replicas sort 2 before 10. */
function index(replica: string, app: string): number {
  const n = Number(replica.slice(app.length + 1));
  return Number.isInteger(n) ? n : 0;
}

export function deriveReplicas(apps: App[]): Replica[] {
  const out: Replica[] = [];
  for (const app of apps) {
    const spec = app.spec;
    const status = app.status;
    for (const [name, node] of Object.entries(status?.placement ?? {})) {
      out.push({
        name,
        app: app.metadata.name,
        namespace: app.metadata.namespace,
        node,
        image: spec?.image ?? "",
        cpu: spec?.resources?.cpu ?? 0,
        memory: spec?.resources?.memory ?? 0,
        usage: status?.usage?.[name] ?? null,
        appReady: status?.readyReplicas ?? 0,
        appDesired: spec?.replicas ?? 1,
      });
    }
  }
  return out.sort(
    (a, b) =>
      a.app.localeCompare(b.app) ||
      index(a.name, a.app) - index(b.name, b.app) ||
      a.name.localeCompare(b.name),
  );
}

/** Per-app rollup of what is running on one node — count plus what it reserves there. */
export interface NodeApp {
  app: string;
  namespace: string;
  image: string;
  replicas: string[];
  /** Reserved on this node by these replicas. */
  cpu: number;
  memory: number;
  /**
   * Measured across the replicas of this app on this node, and how many of them
   * contributed. `sampled === 0` means none were measured — the row should say so rather
   * than draw a zero, which would read as "this app is doing nothing".
   */
  usedCpuPercent: number | null;
  usedMemoryBytes: number;
  sampled: number;
}

/**
 * The apps on `node`, with what each reserves *there*.
 *
 * Grouped by app rather than listed flat: a node running eight replicas of one app is a
 * different thing to understand than one running eight different apps, and a flat list
 * of replica names hides which it is.
 */
export function appsOnNode(apps: App[], node: string): NodeApp[] {
  const byApp = new Map<string, NodeApp>();
  for (const r of deriveReplicas(apps)) {
    if (r.node !== node) continue;
    const key = `${r.namespace}/${r.app}`;
    const entry = byApp.get(key) ?? {
      app: r.app,
      namespace: r.namespace,
      image: r.image,
      replicas: [],
      cpu: 0,
      memory: 0,
      usedCpuPercent: null,
      usedMemoryBytes: 0,
      sampled: 0,
    };
    entry.replicas.push(r.name);
    entry.cpu += r.cpu;
    entry.memory += r.memory;
    if (r.usage) {
      entry.usedMemoryBytes += r.usage.memory_bytes;
      // A replica seen only once has memory but no CPU rate yet; it still counts as
      // sampled, so the row shows measured memory instead of falling back to "not set".
      if (r.usage.cpu_percent != null) {
        entry.usedCpuPercent = (entry.usedCpuPercent ?? 0) + r.usage.cpu_percent;
      }
      entry.sampled += 1;
    }
    byApp.set(key, entry);
  }
  // Heaviest first: on a node that is running out of room, the app responsible for that
  // is the one worth seeing, and alphabetical order buries it. Measured load sorts ahead
  // of reserved — on a cluster that declares no resources, reserved is zero for everything
  // and would leave the ordering arbitrary exactly when the question is "what is busy?".
  return [...byApp.values()].sort(
    (a, b) =>
      (b.usedCpuPercent ?? 0) - (a.usedCpuPercent ?? 0) ||
      b.usedMemoryBytes - a.usedMemoryBytes ||
      b.cpu - a.cpu ||
      b.replicas.length - a.replicas.length,
  );
}
