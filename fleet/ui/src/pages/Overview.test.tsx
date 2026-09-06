// SPDX-License-Identifier: MIT

import { afterEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/render";
import { Overview, verdict } from "./Overview";
import type { Summary } from "@/api/types";

const SUMMARY: Summary = {
  nodes: { total: 4, ready: 3, not_ready: 1, unschedulable: 1 },
  apps: { total: 2, healthy: 1, degraded: 1 },
  replicas: { desired: 7, scheduled: 7, ready: 5, pending: 0 },
  sandboxes: 6,
  capacity: { cpu_cores: 24, memory_bytes: 51539607552 },
  allocated: { cpu_cores: 12, memory_bytes: 25769803776 },
  counts: { apps: 2, nodes: 4 },
  degraded_apps: [{ namespace: "default", name: "api", desired: 4, scheduled: 4, ready: 2 }],
  warnings: [
    {
      namespace: "default",
      reason: "FailedSchedule",
      message: "no node fits",
      involved_kind: "App",
      involved_name: "api",
      timestamp: Math.floor(Date.now() / 1000) - 120,
    },
  ],
  busiest_nodes: [],
  resource_version: 42,
};

function mockApi(body: unknown, status = 200) {
  const fetchMock = vi.fn().mockResolvedValue(
    new Response(JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json" },
    }),
  );
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

describe("Overview", () => {
  /**
   * The page used to open straight into cluster status, which assumes the reader already
   * knows what they are looking at — someone following a shared link does not.
   */
  it("says what fleet is, and which cluster this is, before any number", async () => {
    mockApi(SUMMARY);
    renderWithProviders(<Overview />);

    expect(await screen.findByText(/orchestrator for sandboxed processes/)).toBeInTheDocument();
    expect(screen.getByText(/read-only/)).toBeInTheDocument();
    // Which control plane, so a screenshot of this page is self-identifying.
    expect(screen.getByText("Control plane")).toBeInTheDocument();
  });

  afterEach(() => vi.unstubAllGlobals());

  /** The load-bearing claim about this page: it draws from ONE rollup request and never
   *  lists nodes or apps. If that regresses, the page stops working at scale. */
  it("renders the whole page from a single /api/v1/summary request", async () => {
    const fetchMock = mockApi(SUMMARY);
    renderWithProviders(<Overview />);

    // The counters are split into value and denominator, so scope to the tile.
    const nodes = (await screen.findByText("Nodes ready")).closest("a");
    expect(within(nodes as HTMLElement).getByText("3")).toBeInTheDocument();
    expect(within(nodes as HTMLElement).getByText("/4")).toBeInTheDocument();

    const urls = fetchMock.mock.calls.map((c) => String(c[0]));
    // `/api/v1/version` is the only other read, and it touches no objects.
    expect(urls.filter((u) => u.includes("/nodes") || u.includes("/apps"))).toEqual([]);
    expect(urls).toContain("/api/v1/summary");
  });

  /**
   * Pointed at a control plane older than this dashboard, the rollup arrives without the
   * fields added since. That must degrade to "no strip", not a blank page — which is
   * exactly what an unguarded `busiest_nodes.length` produced.
   */
  it("renders against a rollup with no busiest_nodes", async () => {
    const older = { ...SUMMARY } as Record<string, unknown>;
    delete older["busiest_nodes"];
    mockApi(older);
    renderWithProviders(<Overview />);

    // The rest of the page is intact.
    expect(await screen.findByRole("heading", { name: /1 app degraded/ })).toBeInTheDocument();
    expect(screen.getByText("Nodes ready")).toBeInTheDocument();
    // The strip simply is not there.
    expect(screen.queryByText(/Busiest nodes/)).not.toBeInTheDocument();
  });

  /**
   * Totals answer "how much"; the strip answers "where", which is the question a capacity
   * number always prompts next. It comes from the rollup, so the page still lists nothing.
   */
  it("shows the shape of the cluster without listing nodes", async () => {
    const fetchMock = mockApi({
      ...SUMMARY,
      busiest_nodes: [
        {
          name: "node-a.local",
          ready: true,
          unschedulable: false,
          cpu_used: 6,
          cpu_capacity: 8,
          memory_used: 100,
          memory_capacity: 1000,
          replicas: 4,
        },
        {
          name: "down.local",
          ready: false,
          unschedulable: false,
          cpu_used: 0,
          cpu_capacity: 8,
          memory_used: 0,
          memory_capacity: 1000,
          replicas: 0,
        },
      ],
    });
    renderWithProviders(<Overview />);

    const node = await screen.findByText("node-a.local");
    expect(node.closest("a")).toHaveAttribute("href", "/nodes/node-a.local");
    expect(screen.getByText("75%")).toBeInTheDocument(); // 6 of 8 cores
    expect(screen.getByText("4 replicas")).toBeInTheDocument();
    // A down node says so in words, not only by colour.
    expect(screen.getByText("not ready")).toBeInTheDocument();

    // Still one rollup request and no node list.
    const urls = fetchMock.mock.calls.map((c) => String(c[0]));
    expect(urls.filter((u) => u.includes("/api/v1/nodes"))).toEqual([]);
  });

  /**
   * The page leads with a verdict because "is anything wrong" is the first question, and
   * a grid of counters makes the reader work it out themselves.
   */
  it("leads with a verdict naming what is wrong", async () => {
    mockApi(SUMMARY);
    renderWithProviders(<Overview />);

    const heading = await screen.findByRole("heading", { name: /1 app degraded/ });
    expect(heading).toBeInTheDocument();
    expect(screen.getByText(/2 placed but not ready/)).toBeInTheDocument();
    expect(screen.getByText(/1 node not ready/)).toBeInTheDocument();
  });

  /** The counters are the way in to the pages behind them. */
  it("makes each counter a link to its page", async () => {
    mockApi(SUMMARY);
    renderWithProviders(<Overview />);

    expect((await screen.findByText("Nodes ready")).closest("a")).toHaveAttribute("href", "/nodes");
    expect(screen.getByText("Replicas ready").closest("a")).toHaveAttribute("href", "/apps");
  });

  /**
   * A cluster with nothing in it is also a first-run experience: a grid of zeroes
   * explains nothing, so the page says what this is and what to do next.
   */
  it("teaches instead of showing zeroes on an empty cluster", async () => {
    mockApi({
      ...SUMMARY,
      nodes: { total: 0, ready: 0, not_ready: 0, unschedulable: 0 },
      apps: { total: 0, healthy: 0, degraded: 0 },
      replicas: { desired: 0, scheduled: 0, ready: 0, pending: 0 },
      degraded_apps: [],
      warnings: [],
    });
    renderWithProviders(<Overview />);

    expect(await screen.findByRole("heading", { name: /No nodes have joined/ })).toBeInTheDocument();
    expect(screen.getByText(/Join a node/)).toBeInTheDocument();
    expect(screen.getByText(/fleet agent --server/)).toBeInTheDocument();
  });

  it("shows capacity as committed-of-total in human units", async () => {
    mockApi(SUMMARY);
    renderWithProviders(<Overview />);

    // "12.0 cores" now appears twice — as the committed value and in the free-capacity
    // line beneath it (24 total - 12 used). Scope to the meter.
    const cpu = (await screen.findByRole("meter", { name: "CPU committed" })).closest("div")
      ?.parentElement as HTMLElement;
    expect(within(cpu).getByText(/of 24\.0 cores/)).toBeInTheDocument();
    expect(within(cpu).getByText(/50% committed/)).toBeInTheDocument();

    const mem = (screen.getByRole("meter", { name: "Memory committed" }).closest("div")
      ?.parentElement) as HTMLElement;
    expect(within(mem).getByText(/of 48 GiB/)).toBeInTheDocument();
  });

  /** Placed-but-not-ready and unplaced are different failures, and the page has to
   *  distinguish them — that is why `scheduled` is a column of its own. */
  it("names WHY an app is degraded, not just its numbers", async () => {
    mockApi(SUMMARY);
    renderWithProviders(<Overview />);
    // 4 scheduled of 4 wanted, 2 ready: placed but not starting, which is a different
    // problem (and a different fix) from "nothing fits".
    expect(await screen.findByText(/placed, not passing health checks/)).toBeInTheDocument();

    mockApi({
      ...SUMMARY,
      degraded_apps: [{ namespace: "default", name: "api", desired: 4, scheduled: 1, ready: 1 }],
    });
  });

  it("lists a degraded app with both its scheduled and ready counts", async () => {
    mockApi(SUMMARY);
    renderWithProviders(<Overview />);

    const link = await screen.findByRole("link", { name: "api" });
    expect(link).toHaveAttribute("href", "/apps/default/api");

    // Scoped to the row: bare numbers like "2" appear all over this page.
    const row = link.closest("tr");
    expect(row).not.toBeNull();
    expect(within(row as HTMLElement).getByText("2")).toBeInTheDocument(); // ready
    expect(within(row as HTMLElement).getAllByText("4")).toHaveLength(2); // scheduled, desired
    expect(screen.getByText("no node fits")).toBeInTheDocument();
    expect(screen.getByText("FailedSchedule")).toBeInTheDocument();
  });

  it("reports a healthy cluster without inventing warnings", async () => {
    mockApi({
      ...SUMMARY,
      apps: { total: 2, healthy: 2, degraded: 0 },
      degraded_apps: [],
      warnings: [],
    });
    renderWithProviders(<Overview />);

    expect(await screen.findByText(/Every app has all of its replicas ready/)).toBeInTheDocument();
    expect(screen.getByText("Nothing has gone wrong recently.")).toBeInTheDocument();
  });

  /** A namespace-scoped tenant is refused the cluster rollup by design. The page has to
   *  say so and point somewhere useful, not render an empty dashboard. */
  it("explains a 403 rather than showing an empty cluster", async () => {
    mockApi({ error: "forbidden" }, 403);
    renderWithProviders(<Overview />);

    expect(await screen.findByText(/forbidden/)).toBeInTheDocument();
    expect(screen.getByText(/namespace-scoped token is refused/)).toBeInTheDocument();
    // The 403 guidance is for a tenant; it must not also claim the server is down.
    expect(screen.queryByText(/Nothing answered/)).not.toBeInTheDocument();
  });

  /**
   * The failure an operator actually hits: `make ui-dev` with no control plane running.
   * It used to render a spinner forever with nothing on screen at all.
   */
  it("says the control plane is unreachable instead of loading forever", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    renderWithProviders(<Overview />);

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/Cannot reach the control plane/);
    expect(alert).toHaveTextContent(/Nothing answered/);
    // The dev-server case names the variable that fixes it.
    expect(alert).toHaveTextContent(/FLEET_SERVER/);
    expect(screen.queryByText(/Reading the cluster/)).not.toBeInTheDocument();
  });

  /**
   * Pointed at a control plane older than the dashboard, `/api/v1/summary` falls through
   * to the generic kind route and answers `unknown kind 'summary'`. Shown raw, that
   * sends the reader looking for a resource kind that was never the problem.
   */
  it("explains version skew rather than showing 'unknown kind'", async () => {
    mockApi({ error: "unknown kind 'summary'" }, 404);
    renderWithProviders(<Overview />);

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/older than this dashboard/);
    expect(alert).toHaveTextContent(/api\/v1\/summary/);
    // And it says what still works, so the reader is not left thinking everything broke.
    expect(alert).toHaveTextContent(/other pages still work/);
  });

  /** Polling stops once a query settles into an error, so recovery has to be reachable
   *  without reloading the page. */
  it("offers a retry that asks again", async () => {
    const fetchMock = vi.fn().mockRejectedValue(new TypeError("Failed to fetch"));
    vi.stubGlobal("fetch", fetchMock);
    renderWithProviders(<Overview />);

    await screen.findByRole("alert");
    const before = fetchMock.mock.calls.length;
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(fetchMock.mock.calls.length).toBeGreaterThan(before));
  });

  /**
   * A failing refresh with data already on screen keeps the data — a blank page helps
   * nobody — but must not present stale numbers as current.
   */
  it("marks the data stale when a refresh starts failing", async () => {
    let fail = false;
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async () => {
        if (fail) throw new TypeError("Failed to fetch");
        return new Response(JSON.stringify(SUMMARY), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }),
    );
    renderWithProviders(<Overview />);
    await screen.findByText("3/4");

    fail = true;
    // The refetch interval is 5s; wait for the failure to be observed.
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent(/Not updating/), {
      timeout: 12_000,
    });
    // The last known numbers stay on screen.
    expect(screen.getByText("3/4")).toBeInTheDocument();
  }, 20_000);

  /**
   * The verdict is the page's headline, so its wording is load-bearing: an operator
   * decides whether to keep reading based on it.
   */
  describe("verdict", () => {
    const base: Summary = {
      ...SUMMARY,
      nodes: { total: 3, ready: 3, not_ready: 0, unschedulable: 0 },
      apps: { total: 2, healthy: 2, degraded: 0 },
      replicas: { desired: 6, scheduled: 6, ready: 6, pending: 0 },
    };

    it("is calm when everything is running", () => {
      const v = verdict(base);
      expect(v.tone).toBe("ok");
      expect(v.headline).toBe("Everything is running");
      expect(v.detail).toMatch(/6 of 6 replicas ready/);
    });

    /** Unplaced replicas mean the cluster cannot satisfy what was asked of it — that is
     *  worse than a replica that is placed and still starting. */
    it("is worst when replicas could not be placed", () => {
      const v = verdict({
        ...base,
        replicas: { desired: 6, scheduled: 4, ready: 4, pending: 2 },
        apps: { total: 2, healthy: 1, degraded: 1 },
      });
      expect(v.tone).toBe("bad");
      expect(v.detail).toMatch(/2 replicas could not be placed/);
    });

    it("warns, not alarms, when replicas are placed but not ready", () => {
      const v = verdict({
        ...base,
        replicas: { desired: 6, scheduled: 6, ready: 4, pending: 0 },
        apps: { total: 2, healthy: 1, degraded: 1 },
      });
      expect(v.tone).toBe("warn");
      expect(v.detail).toMatch(/2 placed but not ready/);
    });

    it("says so plainly when no node has joined", () => {
      const v = verdict({ ...base, nodes: { total: 0, ready: 0, not_ready: 0, unschedulable: 0 } });
      expect(v.tone).toBe("muted");
      expect(v.headline).toMatch(/No nodes have joined/);
    });

    it("gets its singulars and plurals right", () => {
      const one = verdict({
        ...base,
        replicas: { desired: 2, scheduled: 1, ready: 1, pending: 1 },
        apps: { total: 1, healthy: 0, degraded: 1 },
      });
      expect(one.headline).toBe("1 app degraded");
      expect(one.detail).toMatch(/1 replica could not be placed/);
    });
  });
});
