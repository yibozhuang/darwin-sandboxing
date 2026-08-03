import { describe, expect, it } from "vitest";
import { appsOnNode, deriveReplicas } from "./replicas";
import type { App } from "./types";

function app(
  name: string,
  placement: Record<string, string>,
  opts: { cpu?: number; mem?: number; ready?: number; replicas?: number; image?: string } = {},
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

  it("excludes apps placed only on other nodes", () => {
    expect(appsOnNode(apps, "node-a").map((a) => a.app)).not.toContain("elsewhere");
    expect(appsOnNode(apps, "node-unknown")).toEqual([]);
  });

  /** Node names contain dots in practice (`mini1-dev.local`); nothing may treat them as
   *  a path or a selector. */
  it("matches node names containing dots exactly", () => {
    const dotted = [app("web", { "web-0": "mini1-dev.local", "web-1": "mini1-dev.other" })];
    expect(appsOnNode(dotted, "mini1-dev.local")[0]?.replicas).toEqual(["web-0"]);
  });
});
