// SPDX-License-Identifier: MIT

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { renderWithProviders } from "@/test/render";
import { AppDetail } from "./AppDetail";
import { NodeDetail } from "./NodeDetail";
import { ResourceDetail, ResourceList } from "./Resource";
import type { App, ClusterEvent, FleetObject, Node, ObjectList } from "@/api/types";

function list(items: unknown[]): ObjectList {
  return { kind: "List", apiVersion: "core/v1", items: items as never, resource_version: 1 };
}

const WEB: App = {
  apiVersion: "core/v1",
  kind: "App",
  metadata: {
    name: "web",
    namespace: "default",
    resource_version: 3,
    creation_timestamp: String(Math.floor(Date.now() / 1000) - 3600),
  },
  spec: {
    image: "web:1",
    replicas: 3,
    ports: [8080],
    resources: { cpu: 1, memory: 536870912 },
    priority: 100,
    health: { port: 8080, path: "/healthz" },
  } as App["spec"],
  status: {
    replicas: 3,
    readyReplicas: 2,
    scheduledReplicas: 2,
    updatedReplicas: 3,
    placement: { "web-0": "node-a", "web-1": "node-b" },
  },
};

const NODE_A: Node = {
  apiVersion: "core/v1",
  kind: "Node",
  metadata: { name: "node-a", namespace: "", resource_version: 1, labels: { zone: "a" } },
  status: {
    ready: true,
    cpu_cores: 8,
    memory_bytes: 16 * 1024 ** 3,
    gpu: false,
    gpu_cores: 8,
    os_version: "15.5",
    sandbox_count: 2,
    subnet: "100.64.1.0/24",
    heartbeat_age_secs: 2,
    allocated: { cpu_cores: 3, memory_bytes: 1024 ** 3 },
  },
};

/** Serves whatever `routes` says, longest prefix first; the watch stream hangs open. */
function mockApi(routes: Record<string, unknown>) {
  const fetchMock = vi.fn().mockImplementation(async (url: string) => {
    if (url.includes("watch=true")) return new Response(new ReadableStream());
    const key = Object.keys(routes)
      .sort((a, b) => b.length - a.length)
      .find((k) => url.startsWith(k));
    if (!key) return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
    const body = routes[key];
    if (body instanceof Error) {
      return new Response(JSON.stringify({ error: body.message }), { status: 404 });
    }
    return new Response(JSON.stringify(body), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

afterEach(() => vi.unstubAllGlobals());

describe("AppDetail", () => {
  const render = () =>
    renderWithProviders(
      <Routes>
        <Route path="/apps/:namespace/:name" element={<AppDetail />} />
      </Routes>,
      { route: "/apps/default/web" },
    );

  it("defaults to one replica without inventing rollout progress or ignoring GPU access", async () => {
    const app = { ...WEB, spec: { image: "web:1", resources: { gpu: true } }, status: { readyReplicas: 1 } };
    mockApi({ "/api/v1/apps/default/web": app, "/api/v1/events": list([]) });
    render();
    expect(await screen.findByText("1/1 ready")).toBeInTheDocument();
    expect(screen.getByText("GPU")).toBeInTheDocument();
    expect(screen.queryByText(/on this spec/)).not.toBeInTheDocument();
  });

  it("shows the spec an operator would otherwise read from YAML", async () => {
    mockApi({ "/api/v1/apps/default/web": WEB, "/api/v1/events": list([]) });
    render();

    expect((await screen.findAllByText("web:1")).length).toBeGreaterThan(0);
    expect(screen.getByText("2/3 ready")).toBeInTheDocument();
    expect(screen.getByText("1 cpu · 512 MiB")).toBeInTheDocument();
    expect(screen.getByText("/healthz on :8080")).toBeInTheDocument();
    expect(screen.getByText("100")).toBeInTheDocument(); // priority
  });

  /**
   * `updatedReplicas` is what the nodes report running the CURRENT spec, so an App
   * part-way through a roll — or held at a canary — is visible without reading events.
   */
  it("shows how far a roll has got", async () => {
    const rolling: App = {
      ...WEB,
      spec: { ...WEB.spec, canary: 34 } as App["spec"], // ceil(3 * 34%) = 2
      status: { ...WEB.status!, updatedReplicas: 1, rolling: ["web-1"] },
    };
    mockApi({ "/api/v1/apps/default/web": rolling, "/api/v1/events": list([]) });
    render();
    expect(await screen.findByText("rolling 1/3")).toBeInTheDocument();

    // Nothing authorized any more, and the canary's share is done: it is held, not stuck.
    cleanup();
    mockApi({
      "/api/v1/apps/default/web": {
        ...rolling,
        status: { ...WEB.status!, updatedReplicas: 2, rolling: [] },
      },
      "/api/v1/events": list([]),
    });
    render();
    expect(await screen.findByText("canary held 2/3")).toBeInTheDocument();
  });

  /**
   * fleet has no per-sandbox object — an App's placement is one map in its status — so
   * this page is the only place a replica is visible at all.
   */
  it("lists each replica and the node it landed on", async () => {
    mockApi({ "/api/v1/apps/default/web": WEB, "/api/v1/events": list([]) });
    render();

    expect(await screen.findByText("web-0")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "node-a" })).toHaveAttribute("href", "/nodes/node-a");
    expect(screen.getByRole("link", { name: "node-b" })).toBeInTheDocument();
  });

  /** Desired 3, placed 2 — the missing one fits nowhere, which is the actionable fact. */
  it("calls out replicas the scheduler could not place", async () => {
    mockApi({ "/api/v1/apps/default/web": WEB, "/api/v1/events": list([]) });
    render();
    expect(await screen.findByText("1 unplaced")).toBeInTheDocument();
  });

  it("explains an empty placement rather than showing a blank panel", async () => {
    const unplaced = { ...WEB, status: { ...WEB.status, placement: {}, scheduledReplicas: 0 } };
    mockApi({ "/api/v1/apps/default/web": unplaced, "/api/v1/events": list([]) });
    render();
    expect(await screen.findByText(/scheduler found no node that fits/)).toBeInTheDocument();
  });

  /**
   * Logs fan out to every node the App runs on, so they are fetched only when asked —
   * opening a detail page must not hit the whole placement.
   */
  it("does not fetch logs until asked", async () => {
    const fetchMock = mockApi({
      "/api/v1/apps/default/web": WEB,
      "/api/v1/events": list([]),
      "/api/v1/apps/default/web/logs": "web-0: listening on :8080",
    });
    render();
    await screen.findAllByText("web:1");

    const logUrls = () =>
      fetchMock.mock.calls.map((c) => String(c[0])).filter((u) => u.endsWith("/logs"));
    expect(logUrls()).toHaveLength(0);

    await userEvent.click(screen.getByRole("button", { name: "Fetch logs" }));
    expect(await screen.findByText(/listening on :8080/)).toBeInTheDocument();
    expect(logUrls().length).toBeGreaterThan(0);
  });

  /** Events name their involved object; this page must show only the ones about it. */
  it("shows only events naming this app", async () => {
    const event = (name: string, target: string, ns = "default"): ClusterEvent => ({
      apiVersion: "core/v1",
      kind: "Event",
      metadata: {
        name,
        namespace: ns,
        resource_version: 1,
        creation_timestamp: String(Math.floor(Date.now() / 1000)),
      },
      spec: {
        type: "Normal",
        reason: name,
        message: `about ${target}`,
        involvedObject: { kind: "App", name: target },
      },
    });
    mockApi({
      "/api/v1/apps/default/web": WEB,
      "/api/v1/events": list([
        event("Mine", "web"),
        event("SomeoneElses", "api"),
        event("OtherNamespace", "web", "team-b"),
      ]),
    });
    render();

    expect(await screen.findByText("Mine")).toBeInTheDocument();
    expect(screen.queryByText("SomeoneElses")).not.toBeInTheDocument();
    expect(screen.queryByText("OtherNamespace")).not.toBeInTheDocument();
  });

  it("reports a missing app instead of rendering an empty page", async () => {
    mockApi({ "/api/v1/apps/default/web": new Error("no App default/web"), "/api/v1/events": list([]) });
    render();
    expect(await screen.findByText(/no App default\/web/)).toBeInTheDocument();
  });
});

describe("NodeDetail", () => {
  const render = () =>
    renderWithProviders(
      <Routes>
        <Route path="/nodes/:name" element={<NodeDetail />} />
      </Routes>,
      { route: "/nodes/node-a" },
    );

  /**
   * The capacity panel is the reason to open this page, and it only exists because the
   * read asks the server to compute allocation. Omitting it once made a node report
   * committing nothing while the list showed it half full.
   */
  it("asks for allocation and shows committed vs. capacity", async () => {
    const fetchMock = mockApi({ "/api/v1/nodes//node-a": NODE_A, "/api/v1/apps": list([]) });
    render();

    expect(await screen.findByText(/3\.0 of 8\.0 cores committed/)).toBeInTheDocument();
    expect(screen.getByText(/1\.0 GiB of 16 GiB committed/)).toBeInTheDocument();
    expect(screen.getByText("38% of capacity (dominant resource)")).toBeInTheDocument();
    // Reservations are labelled as such, and measured usage is reported separately —
    // this node's agent sends none, so it says so rather than showing zero.
    expect(screen.getByText("not reported")).toBeInTheDocument();
    expect(screen.getByText("8 cores")).toBeInTheDocument();

    const nodeGet = fetchMock.mock.calls
      .map((c) => String(c[0]))
      .find((u) => u.startsWith("/api/v1/nodes//node-a"));
    expect(nodeGet).toContain("allocation=true");
  });

  /**
   * A Node records nothing about its replicas — the App placements do. This page has to
   * invert them, and getting that wrong shows an empty node that is actually busy.
   */
  it("derives what is running here by inverting every App's placement", async () => {
    mockApi({
      "/api/v1/nodes//node-a": NODE_A,
      "/api/v1/apps": list([
        WEB, // web-0 here, web-1 elsewhere
        {
          ...WEB,
          metadata: { ...WEB.metadata, name: "api" },
          spec: { ...WEB.spec, image: "api:1", resources: { cpu: 2, memory: 100 } },
          status: { placement: { "api-0": "node-a", "api-1": "node-z" } },
        },
      ]),
    });
    render();

    // Grouped by app — two apps, two replicas here.
    expect(await screen.findByText(/2 apps, 2 replicas/)).toBeInTheDocument();
    expect(screen.getByText("web-0")).toBeInTheDocument();
    expect(screen.getByText("api-0")).toBeInTheDocument();
    // Replicas placed on OTHER nodes must not appear.
    expect(screen.queryByText("web-1")).not.toBeInTheDocument();
    expect(screen.queryByText("api-1")).not.toBeInTheDocument();
  });

  /** The point of the panel: what each app costs this machine, not just that it is here. */
  it("shows what each app reserves on this node, and its share of it", async () => {
    mockApi({
      "/api/v1/nodes//node-a": NODE_A, // 8 cores
      "/api/v1/apps": list([
        {
          ...WEB,
          spec: { ...WEB.spec, resources: { cpu: 1, memory: 536870912 } },
          status: { placement: { "web-0": "node-a", "web-1": "node-a" } },
        },
      ]),
    });
    render();

    // Two replicas at 1 core each = 2 cores of the node's 8 = 25%. Scoped to the row,
    // since a bare "2" appears in several places on this page. Nothing measured these
    // replicas, so the share falls back to what they reserve.
    const row = (await screen.findByText("web-0, web-1")).closest("tr") as HTMLElement;
    expect(within(row).getByText("2")).toBeInTheDocument(); // replica count
    expect(within(row).getByText("2.0 reserved")).toBeInTheDocument(); // cores
    expect(within(row).getByText("25%")).toBeInTheDocument();
  });

  /**
   * The row's headline number is what the sandboxes are USING; the reservation sits under
   * it as context. A cluster whose Apps declare no `resources` reserves nothing and can
   * still be flat out, and the row that shows only the reservation says the opposite.
   */
  it("leads a node's app row with measured usage, not the reservation", async () => {
    mockApi({
      "/api/v1/nodes//node-a": NODE_A, // 8 cores
      "/api/v1/apps": list([
        {
          ...WEB,
          spec: { image: "web:1", replicas: 2 }, // reserves nothing
          status: {
            placement: { "web-0": "node-a", "web-1": "node-a" },
            // 4 cores' worth between them, on a node advertising 8.
            usage: {
              "web-0": { cpu_percent: 300, memory_bytes: 1024 ** 3, processes: 5 },
              "web-1": { cpu_percent: 100, memory_bytes: 1024 ** 3, processes: 2 },
            },
          },
        },
      ]),
    });
    render();

    const row = (await screen.findByText("web-0, web-1")).closest("tr") as HTMLElement;
    expect(within(row).getByText("4.0")).toBeInTheDocument(); // measured cores
    expect(within(row).getByText("2.0 GiB")).toBeInTheDocument();
    expect(within(row).queryByText(/reserved/)).not.toBeInTheDocument();
    // The share is of what is being used — 4 of 8 cores — not of the (zero) reservation.
    expect(within(row).getByText("50%")).toBeInTheDocument();
  });

  /**
   * The two numbers answer different questions, and a cluster whose Apps declare no
   * resources can only answer one of them. They must never be shown as the same thing.
   */
  it("separates what is measured from what was reserved", async () => {
    const measured = {
      ...NODE_A,
      status: {
        ...NODE_A.status,
        allocated: { cpu_cores: 4, memory_bytes: 2 * 1024 ** 3 },
        used: { cpu_percent: 250, memory_bytes: 1024 ** 3, sampled: 2 },
      },
    };
    mockApi({
      "/api/v1/nodes/default/node-a": measured,
      "/api/v1/nodes//node-a": measured,
      "/api/v1/apps": list([]),
    });
    render();

    // 250% of one core = 2.5 cores actually busy, over 2 sampled sandboxes.
    expect(await screen.findByText(/2\.5 cores · 1\.0 GiB across 2 sampled sandboxes/)).toBeInTheDocument();
    // …and the reservation is still shown, separately and labelled.
    expect(screen.getByText(/4\.0 of 8\.0 cores committed/)).toBeInTheDocument();
  });

  /**
   * An App with no `resources` block is unconstrained, not unknown — the scheduler places
   * it without reserving anything, which is why a busy node can read 0% committed. A bare
   * dash there sends the reader looking for a bug that is not there.
   */
  it("says an app declares no resources rather than showing a blank", async () => {
    mockApi({
      "/api/v1/nodes//node-a": { ...NODE_A, status: { ...NODE_A.status, allocated: { cpu_cores: 0, memory_bytes: 0 } } },
      "/api/v1/nodes/default/node-a": { ...NODE_A, status: { ...NODE_A.status, allocated: { cpu_cores: 0, memory_bytes: 0 } } },
      "/api/v1/apps": list([
        {
          ...WEB,
          // No `resources` at all — the common case on a cluster that never set them.
          spec: { image: "web:1", replicas: 1 },
          status: { placement: { "web-0": "node-a" } },
        },
      ]),
    });
    render();

    // Nothing reserved and nothing measured: an em dash, never a 0 that would read as
    // "this app is idle".
    expect((await screen.findAllByText("—")).length).toBeGreaterThan(0);
    // The panel explains the blanks, and the 0% gauge explains itself too — both, since
    // a reader may look at either first.
    expect(screen.getByText(/do not appear in the committed totals/)).toBeInTheDocument();
    expect(screen.getByText(/apps here declare no CPU or memory reservations/)).toBeInTheDocument();
  });

  /** An empty node explains itself differently depending on WHY it is empty. */
  it("explains an empty node rather than just saying nothing is here", async () => {
    const notReady = { ...NODE_A, status: { ...NODE_A.status, ready: false } };
    mockApi({ "/api/v1/nodes//node-a": notReady, "/api/v1/apps": list([]) });
    render();
    expect(await screen.findByText(/rescheduled elsewhere/)).toBeInTheDocument();
  });

  it("shows labels, which is what an App's placement selector matches on", async () => {
    mockApi({ "/api/v1/nodes//node-a": NODE_A, "/api/v1/apps": list([]) });
    render();
    expect(await screen.findByText("zone=a")).toBeInTheDocument();
  });

  it("says a node is not reporting rather than showing a blank heartbeat", async () => {
    const silent = { ...NODE_A, status: { ...NODE_A.status, heartbeat_age_secs: undefined } };
    mockApi({ "/api/v1/nodes//node-a": silent, "/api/v1/apps": list([]) });
    render();
    expect(await screen.findByText(/not reporting/)).toBeInTheDocument();
  });
});

describe("generic resource pages", () => {
  const KINDS = [
    { kind: "Config", apiVersion: "core/v1", namespaced: true, plural: "configs" },
    { kind: "Secret", apiVersion: "core/v1", namespaced: true, plural: "secrets" },
    { kind: "Node", apiVersion: "core/v1", namespaced: false, plural: "nodes" },
  ];

  const config: FleetObject = {
    apiVersion: "core/v1",
    kind: "Config",
    metadata: { name: "web-settings", namespace: "default", resource_version: 38 },
    spec: { data: { greeting: "hello" } },
  };

  it("renders a list for a kind it has no hand-built page for", async () => {
    mockApi({ "/api/v1/kinds": KINDS, "/api/v1/configs": list([config]) });
    renderWithProviders(
      <Routes>
        <Route path="/r/:plural" element={<ResourceList />} />
      </Routes>,
      { route: "/r/configs" },
    );

    expect(await screen.findByText("Config")).toBeInTheDocument();
    expect(screen.getByText("web-settings")).toBeInTheDocument();
    expect(screen.getByText(/namespaced/)).toBeInTheDocument();
  });

  /** A cluster-scoped kind has an empty namespace on every object; a Namespace column
   *  would be a column of nothing. */
  it("drops the namespace column for a cluster-scoped kind", async () => {
    mockApi({ "/api/v1/kinds": KINDS, "/api/v1/nodes": list([NODE_A]) });
    renderWithProviders(
      <Routes>
        <Route path="/r/:plural" element={<ResourceList />} />
      </Routes>,
      { route: "/r/nodes" },
    );

    await screen.findByText("node-a");
    expect(screen.queryByRole("columnheader", { name: "Namespace" })).not.toBeInTheDocument();
    expect(screen.getByText(/cluster-scoped/)).toBeInTheDocument();
  });

  it("shows spec and status as YAML on the detail page", async () => {
    mockApi({ "/api/v1/configs/default/web-settings": config });
    renderWithProviders(
      <Routes>
        <Route path="/r/:plural/:namespace/:name" element={<ResourceDetail />} />
      </Routes>,
      { route: "/r/configs/default/web-settings" },
    );

    expect(await screen.findByText(/greeting: hello/)).toBeInTheDocument();
    expect(screen.getByText("38")).toBeInTheDocument(); // resource version
    // No controller writes a Config's status, so the page has to say so rather than
    // showing an empty box that reads like a bug.
    expect(screen.getByText(/No status yet/)).toBeInTheDocument();
  });

  /**
   * A Secret's spec is stripped on every read path — only the key names come back.
   * Rendering an empty spec without explaining it would look like a broken page.
   */
  it("explains why a Secret has no spec", async () => {
    mockApi({
      "/api/v1/secrets/default/db": {
        apiVersion: "core/v1",
        kind: "Secret",
        metadata: { name: "db", namespace: "default", resource_version: 1 },
        spec: {},
        status: { keys: ["password", "url"] },
      },
    });
    renderWithProviders(
      <Routes>
        <Route path="/r/:plural/:namespace/:name" element={<ResourceDetail />} />
      </Routes>,
      { route: "/r/secrets/default/db" },
    );

    expect(await screen.findByText(/write-only over the API/)).toBeInTheDocument();
    expect(screen.getByText("password, url")).toBeInTheDocument();
  });

  /** An empty namespace can't be a URL segment, so the list links it as "-" and the
   *  detail page has to turn it back — or every cluster-scoped object 404s. */
  it("turns the '-' namespace placeholder back into an empty namespace", async () => {
    const fetchMock = mockApi({ "/api/v1/nodes//node-a": NODE_A });
    renderWithProviders(
      <Routes>
        <Route path="/r/:plural/:namespace/:name" element={<ResourceDetail />} />
      </Routes>,
      { route: "/r/nodes/-/node-a" },
    );

    await screen.findByText("cluster-scoped");
    const urls = fetchMock.mock.calls.map((c) => String(c[0]));
    expect(urls.some((u) => u.startsWith("/api/v1/nodes//node-a"))).toBe(true);
    expect(urls.some((u) => u.includes("/nodes/-/"))).toBe(false);
  });

  it("links a row to its detail page", async () => {
    mockApi({
      "/api/v1/kinds": KINDS,
      "/api/v1/configs": list([config]),
      // The detail route the click navigates to. Without it the prefix match would
      // serve the LIST for the object read, and the page would render an empty spec.
      "/api/v1/configs/default/web-settings": config,
    });
    renderWithProviders(
      <Routes>
        <Route path="/r/:plural" element={<ResourceList />} />
        <Route path="/r/:plural/:namespace/:name" element={<ResourceDetail />} />
      </Routes>,
      { route: "/r/configs" },
    );

    const row = (await screen.findByText("web-settings")).closest('[role="row"]');
    expect(row).not.toBeNull();
    await userEvent.click(within(row as HTMLElement).getByText("web-settings"));
    expect(await screen.findByText(/greeting: hello/)).toBeInTheDocument();
  });
});
