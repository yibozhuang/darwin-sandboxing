/**
 * Replicas, derived from App placement maps.
 *
 * There is no Replica object and no per-sandbox object in fleet — an App's placement is
 * one compact `{replica: node}` map in its status, which is what keeps object count tied
 * to apps rather than sandboxes. So a replica view has to be *computed*, and the App list
 * the page already holds is the only input it needs.
 *
 * What the API does **not** expose is per-replica readiness: the control plane knows
 * which replicas passed their health check (it is in the in-memory liveness set), but it
 * publishes only a `readyReplicas` count. So a replica here carries its placement, which
 * is certain, and its App's readiness as context — never an invented per-replica verdict.
 */
import type { App } from "./types";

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
        appReady: status?.readyReplicas ?? 0,
        appDesired: spec?.replicas ?? 0,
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
  cpu: number;
  memory: number;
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
    };
    entry.replicas.push(r.name);
    entry.cpu += r.cpu;
    entry.memory += r.memory;
    byApp.set(key, entry);
  }
  // Heaviest first: on a node that is running out of room, the app responsible for that
  // is the one worth seeing, and alphabetical order buries it.
  return [...byApp.values()].sort((a, b) => b.cpu - a.cpu || b.replicas.length - a.replicas.length);
}
