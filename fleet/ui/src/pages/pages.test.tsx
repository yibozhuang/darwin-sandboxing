// SPDX-License-Identifier: MIT

import { afterEach, describe, expect, it, vi } from "vitest";
import { screen, within } from "@testing-library/react";
import { renderWithProviders } from "@/test/render";
import { Apps } from "./Apps";
import { Nodes } from "./Nodes";
import { Events } from "./Events";
import { summarize } from "./Resource";
import type { App, ClusterEvent, Node, ObjectList } from "@/api/types";

function list<T>(items: T[]): ObjectList {
  return {
    kind: "List",
    apiVersion: "core/v1",
    items: items as never,
    resource_version: 1,
  };
}

function app(name: string, replicas: number, ready: number, scheduled = replicas): App {
  return {
    apiVersion: "core/v1",
    kind: "App",
    metadata: { name, namespace: "default", resource_version: 1 },
    spec: { image: `${name}:1`, replicas, resources: {}, ports: [8080] } as App["spec"],
    status: {
      replicas,
      readyReplicas: ready,
      scheduledReplicas: scheduled,
      updatedReplicas: replicas,
      placement: {},
    },
  };
}

function node(name: string, ready: boolean, extra: Partial<Node> = {}): Node {
  return {
    apiVersion: "core/v1",
    kind: "Node",
    metadata: { name, namespace: "", resource_version: 1 },
    status: {
      ready,
      cpu_cores: 8,
      memory_bytes: 8 * 1024 ** 3,
      gpu: false,
      os_version: "15.5",
      sandbox_count: 2,
      allocated: { cpu_cores: 4, memory_bytes: 2 * 1024 ** 3 },
    },
    ...extra,
  };
}

/** Routes every request to whatever `byPath` says, and never resolves the watch stream —
 *  a hanging body is exactly what an open SSE connection looks like. */
function mockApi(byPath: Record<string, unknown>) {
  const fetchMock = vi.fn().mockImplementation(async (url: string) => {
    if (url.includes("watch=true")) return new Response(new ReadableStream());
    const key = Object.keys(byPath).find((k) => url.startsWith(k));
    const body = key ? byPath[key] : list([]);
    return new Response(JSON.stringify(body), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

afterEach(() => vi.unstubAllGlobals());

describe("Apps", () => {
  it("lists apps with their ready and placed counts", async () => {
    mockApi({ "/api/v1/apps": list([app("web", 3, 3), app("api", 4, 1)]) });
    renderWithProviders(<Apps />);

    expect(await screen.findByText("3/3")).toBeInTheDocument();
    expect(screen.getByText("1/4")).toBeInTheDocument();
    expect(screen.getByText("web:1")).toBeInTheDocument();
  });

  /** The reason to open this page is usually that something is broken; alphabetical
   *  order would bury it below the healthy apps. */
  it("puts unhealthy apps first", async () => {
    mockApi({ "/api/v1/apps": list([app("aaa-healthy", 1, 1), app("zzz-broken", 2, 0)]) });
    renderWithProviders(<Apps />);

    await screen.findByText("1/1");
    const rows = screen.getAllByRole("row").slice(1); // skip the header row
    expect(within(rows[0] as HTMLElement).getByText("zzz-broken")).toBeInTheDocument();
  });

  it("says so when there is nothing deployed", async () => {
    mockApi({ "/api/v1/apps": list([]) });
    renderWithProviders(<Apps />);
    expect(await screen.findByText("No apps deployed.")).toBeInTheDocument();
  });
});

describe("Nodes", () => {
  /** The utilization column is the point of this page, and it only exists because the
   *  list asks the server to compute allocation. */
  it("requests allocation and shows committed vs. capacity", async () => {
    const fetchMock = mockApi({ "/api/v1/nodes": list([node("node-a", true)]) });
    renderWithProviders(<Nodes />);

    await screen.findByText("node-a");
    const urls = fetchMock.mock.calls.map((c) => String(c[0]));
    expect(urls.some((u) => u.includes("/api/v1/nodes") && u.includes("allocation=true"))).toBe(
      true,
    );
    expect(screen.getByText("Ready")).toBeInTheDocument();
    expect(screen.getByText("50%")).toBeInTheDocument(); // 4 of 8 cores
  });

  /**
   * An older control plane ignores `?allocation=true` and sends no allocation at all.
   * Folding that into 0 would print "0% committed" on a node that is in fact full — a
   * false statement, which is worse than an absent one.
   */
  it("shows a dash, not 0%, when the control plane reports no allocation", async () => {
    const noAlloc = node("node-a", true);
    delete (noAlloc.status as { allocated?: unknown }).allocated;
    mockApi({ "/api/v1/nodes": list([noAlloc]) });
    renderWithProviders(<Nodes />);

    await screen.findByText("node-a");
    expect(screen.queryByText("0%")).not.toBeInTheDocument();
    // Capacity is still known and still shown; only the committed half is unknown, so
    // each of the CPU and memory cells reads "— / <capacity>".
    expect(screen.getAllByText(/8\.0/).length).toBeGreaterThan(0);
    expect(screen.getAllByText("—").length).toBeGreaterThanOrEqual(3);
  });

  /** A node can be Ready and Cordoned at once — it keeps its work and takes no more.
   *  Reporting only "Ready" would hide a cordon an operator forgot to undo. */
  it("distinguishes cordoned and draining from ready", async () => {
    mockApi({
      "/api/v1/nodes": list([
        node("a", true, { spec: { unschedulable: true, draining: false } }),
        node("b", true, { spec: { unschedulable: true, draining: true } }),
        node("c", false),
      ]),
    });
    renderWithProviders(<Nodes />);

    expect(await screen.findByText("Cordoned")).toBeInTheDocument();
    expect(screen.getByText("Draining")).toBeInTheDocument();
    expect(screen.getByText("NotReady")).toBeInTheDocument();
  });
});

describe("Events", () => {
  const event = (reason: string, type: "Normal" | "Warning", at: number): ClusterEvent => ({
    apiVersion: "core/v1",
    kind: "Event",
    metadata: {
      name: `${reason}.${at}`,
      namespace: "default",
      resource_version: 1,
      creation_timestamp: String(at),
    },
    spec: { type, reason, message: `${reason} happened`, involvedObject: { kind: "App", name: "web" } },
  });

  it("shows newest first", async () => {
    const now = Math.floor(Date.now() / 1000);
    mockApi({
      "/api/v1/events": list([event("Older", "Normal", now - 600), event("Newer", "Normal", now)]),
    });
    renderWithProviders(<Events />);

    await screen.findByText("Newer");
    const rows = screen.getAllByRole("row").slice(1);
    expect(within(rows[0] as HTMLElement).getByText("Newer")).toBeInTheDocument();
  });
});

describe("summarize", () => {
  /** The generic list renders any kind, including custom ones whose spec can nest
   *  arbitrarily deep. The summary column has to stay one readable line. */
  it("shows scalar fields and skips nested ones", () => {
    expect(summarize({ image: "web:1", replicas: 2 })).toBe("image=web:1  replicas=2");
    expect(summarize({ ports: [80, 443] })).toBe("ports=[80,443]");
    expect(summarize({ deeply: { nested: { thing: 1 } }, port: 8080 })).toBe("port=8080");
  });

  it("is bounded regardless of how many fields a spec has", () => {
    const wide = Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`f${i}`, i]));
    expect(summarize(wide).split("  ")).toHaveLength(3);
  });

  it("handles an object with no spec at all", () => {
    expect(summarize(undefined)).toBe("");
    expect(summarize(null)).toBe("");
    expect(summarize("a string")).toBe("");
  });
});
