// SPDX-License-Identifier: MIT

import { describe, expect, it } from "vitest";
import { appsOnNode, deriveReplicas } from "./replicas";
import type { App } from "./types";

function app(
  name: string,
  placement: Record<string, string>,
  opts: {
    cpu?: number;
    mem?: number;
    ready?: number;
    replicas?: number;
    image?: string;
    usage?: Record<string, { cpu_percent?: number; memory_bytes: number; processes?: number }>;
    // (normalized below into the wire shape, where `processes` is always present)
  } = {},
): App {
  return {
    apiVersion: "core/v1",
    kind: "App",
    metadata: { name, namespace: "default", resource_version: 1 },
    spec: {
      image: opts.image ?? `${name}:1`,
      replicas: opts.replicas ?? Object.keys(placement).length,
      resources: { cpu: opts.cpu ?? 1, memory: opts.mem ?? 1024 },
    } as App["spec"],
    status: {
      placement,
      readyReplicas: opts.ready ?? 0,
      replicas: opts.replicas ?? 0,
      scheduledReplicas: Object.keys(placement).length,
      updatedReplicas: opts.replicas ?? 0,
      ...(opts.usage
        ? {
            usage: Object.fromEntries(
              Object.entries(opts.usage).map(([k, u]) => [
                k,
                { memory_bytes: u.memory_bytes, processes: u.processes ?? 1, ...(u.cpu_percent != null ? { cpu_percent: u.cpu_percent } : {}) },
              ]),
            ),
          }
        : {}),
    },
  };
}

describe("deriveReplicas", () => {
  it("flattens every App's placement into replica rows", () => {
    const rows = deriveReplicas([
      app("web", { "web-0": "node-a", "web-1": "node-b" }),
      app("api", { "api-0": "node-a" }),
    ]);
    expect(rows.map((r) => [r.name, r.node])).toEqual([
      ["api-0", "node-a"],
      ["web-0", "node-a"],
      ["web-1", "node-b"],
    ]);
  });

  /** `web-10` must not sort between `web-1` and `web-2`. */
  it("orders replicas numerically, not lexically", () => {
    const placement: Record<string, string> = {};
    for (const i of [0, 1, 2, 10, 11]) placement[`web-${i}`] = "node-a";
    expect(deriveReplicas([app("web", placement)]).map((r) => r.name)).toEqual([
      "web-0",
      "web-1",
      "web-2",
      "web-10",
      "web-11",
    ]);
  });

  it("carries the App's per-replica request, not its total", () => {
    const [r] = deriveReplicas([app("web", { "web-0": "node-a", "web-1": "node-a" }, { cpu: 1.5 })]);
    expect(r?.cpu).toBe(1.5);
  });

  /**
   * The API publishes a ready COUNT per App and never says which replicas it refers to,
   * so a replica carries its App's readiness as context — it must not be re-labelled as
   * a per-replica verdict.
   */
  it("reports readiness per App, never per replica", () => {
    const rows = deriveReplicas([
      app("web", { "web-0": "node-a", "web-1": "node-b" }, { ready: 1, replicas: 2 }),
    ]);
    expect(rows.every((r) => r.appReady === 1 && r.appDesired === 2)).toBe(true);
    expect(rows[0]).not.toHaveProperty("ready");
  });

  /**
   * Reserved and measured are different claims. Losing the distinction here is how a
   * cluster that declares no `resources` looks idle while its machines are saturated.
   */
  it("carries measured usage alongside the reservation", () => {
    const [r] = deriveReplicas([
      app(
        "web",
        { "web-0": "node-a" },
        { cpu: 1, usage: { "web-0": { cpu_percent: 220, memory_bytes: 4096, processes: 6 } } },
      ),
    ]);
    expect(r?.cpu).toBe(1);
    expect(r?.usage).toEqual({ cpu_percent: 220, memory_bytes: 4096, processes: 6 });
  });

  /** Unmeasured must stay distinguishable from measured-and-idle, all the way down. */
  it("reports no usage as null rather than a zeroed measurement", () => {
    const [r] = deriveReplicas([app("web", { "web-0": "node-a" })]);
    expect(r?.usage).toBeNull();
  });

  it("yields nothing for an App the scheduler has not placed", () => {
    expect(deriveReplicas([app("web", {})])).toEqual([]);
    expect(deriveReplicas([])).toEqual([]);
  });
});

describe("appsOnNode", () => {
  const apps = [
    app("web", { "web-0": "node-a", "web-1": "node-a", "web-2": "node-b" }, { cpu: 1, mem: 512 }),
    app("api", { "api-0": "node-a" }, { cpu: 4, mem: 2048 }),
    app("elsewhere", { "elsewhere-0": "node-z" }, { cpu: 8 }),
  ];

  it("groups by app and sums what each reserves on that node only", () => {
    const on = appsOnNode(apps, "node-a");
    const web = on.find((a) => a.app === "web");
    // Two of web's three replicas are here, so it reserves 2 cores here, not 3.
    expect(web?.replicas).toEqual(["web-0", "web-1"]);
    expect(web?.cpu).toBe(2);
    expect(web?.memory).toBe(1024);
  });

  /** On a node running out of room, the app responsible is the one worth seeing first. */
  it("puts the heaviest app first", () => {
    expect(appsOnNode(apps, "node-a").map((a) => a.app)).toEqual(["api", "web"]);
  });

  it("sums measured usage per app across its replicas on that node", () => {
    const measured = [
      app(
        "web",
        { "web-0": "node-a", "web-1": "node-a", "web-2": "node-b" },
        {
          cpu: 1,
          usage: {
            "web-0": { cpu_percent: 150, memory_bytes: 1000, processes: 3 },
            "web-1": { cpu_percent: 50, memory_bytes: 500, processes: 1 },
            // On another node: must not be counted here.
            "web-2": { cpu_percent: 900, memory_bytes: 9000, processes: 9 },
          },
        },
      ),
    ];
    const web = appsOnNode(measured, "node-a")[0];
    expect(web?.usedCpuPercent).toBe(200);
    expect(web?.usedMemoryBytes).toBe(1500);
    expect(web?.sampled).toBe(2);
  });

  /**
   * A replica seen once has memory but no CPU rate yet. It still counts as sampled, so
   * the row shows its measured memory rather than falling back to the reservation.
   */
  it("counts a replica with memory but no CPU rate as sampled", () => {
    const partial = [
      app("web", { "web-0": "node-a" }, { usage: { "web-0": { memory_bytes: 800 } } }),
    ];
    const web = appsOnNode(partial, "node-a")[0];
    expect(web?.sampled).toBe(1);
    expect(web?.usedCpuPercent).toBeNull();
    expect(web?.usedMemoryBytes).toBe(800);
  });

  /**
   * On a cluster whose Apps declare no `resources`, every reservation is zero and sorting
   * by it is arbitrary — precisely when the reader is asking which app is loading the box.
   */
  it("orders by measured load when nothing declares resources", () => {
    const none = [
      app("quiet", { "quiet-0": "node-a" }, { cpu: 0, usage: { "quiet-0": { cpu_percent: 5, memory_bytes: 10 } } }),
      app("busy", { "busy-0": "node-a" }, { cpu: 0, usage: { "busy-0": { cpu_percent: 800, memory_bytes: 10 } } }),
    ];
    expect(appsOnNode(none, "node-a").map((a) => a.app)).toEqual(["busy", "quiet"]);
  });

  it("excludes apps placed only on other nodes", () => {
    expect(appsOnNode(apps, "node-a").map((a) => a.app)).not.toContain("elsewhere");
    expect(appsOnNode(apps, "node-unknown")).toEqual([]);
  });

  /** Node names contain dots in practice (`node-a.local`); nothing may treat them as
   *  a path or a selector. */
  it("matches node names containing dots exactly", () => {
    const dotted = [app("web", { "web-0": "node-a.local", "web-1": "node-a.other" })];
    expect(appsOnNode(dotted, "node-a.local")[0]?.replicas).toEqual(["web-0"]);
  });
});
