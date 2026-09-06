// SPDX-License-Identifier: MIT

import { afterEach, describe, expect, it, vi } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { renderWithProviders } from "@/test/render";
import { Layout } from "./Layout";
import { setToken } from "@/auth/session";

const KINDS = [
  { kind: "App", apiVersion: "core/v1", namespaced: true, plural: "apps" },
  { kind: "Node", apiVersion: "core/v1", namespaced: false, plural: "nodes" },
  { kind: "Config", apiVersion: "core/v1", namespaced: true, plural: "configs" },
  { kind: "Widget", apiVersion: "core/v1", namespaced: true, plural: "widgets" },
];

const SUMMARY = {
  nodes: { total: 4, ready: 4, not_ready: 0, unschedulable: 0 },
  apps: { total: 7, healthy: 7, degraded: 0 },
  replicas: { desired: 0, scheduled: 0, ready: 0, pending: 0 },
  sandboxes: 0,
  capacity: { cpu_cores: 0, memory_bytes: 0 },
  allocated: { cpu_cores: 0, memory_bytes: 0 },
  counts: { apps: 7, nodes: 4, configs: 2, widgets: 5, events: 11, services: 1 },
  degraded_apps: [],
  warnings: [],
  resource_version: 1,
};

function mockApi(overrides: Record<string, { body: unknown; status?: number }> = {}) {
  const routes: Record<string, { body: unknown; status?: number }> = {
    "/api/v1/summary": { body: SUMMARY },
    "/api/v1/kinds": { body: KINDS },
    "/api/v1/version": { body: { version: "0.1.12" } },
    ...overrides,
  };
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation(async (url: string) => {
      const key = Object.keys(routes).find((k) => url.startsWith(k));
      const hit = key ? routes[key]! : { body: {}, status: 200 };
      return new Response(JSON.stringify(hit.body), {
        status: hit.status ?? 200,
        headers: { "content-type": "application/json" },
      });
    }),
  );
}

function render(onSignOut = vi.fn()) {
  renderWithProviders(
    <Routes>
      <Route element={<Layout onSignOut={onSignOut} />}>
        <Route index element={<div>page body</div>} />
      </Route>
    </Routes>,
  );
  return onSignOut;
}

afterEach(() => {
  vi.unstubAllGlobals();
  setToken(null);
});

describe("Layout", () => {
  it("renders the fixed nav and the routed page", async () => {
    mockApi();
    render();

    expect(await screen.findByRole("link", { name: /Overview/ })).toBeInTheDocument();
    for (const label of ["Apps", "Nodes", "Networking", "Events"]) {
      expect(screen.getByRole("link", { name: new RegExp(label) })).toBeInTheDocument();
    }
    expect(screen.getByText("page body")).toBeInTheDocument();
  });

  /**
   * The counts come from the cluster rollup, so the sidebar never lists an object to
   * render a badge — which is what keeps it working at 5000 nodes.
   */
  it("badges nav items from the rollup, not from lists", async () => {
    mockApi();
    render();

    // Wait on the accessible name INCLUDING the badge: the link renders immediately and
    // the count arrives with the rollup, so asserting on the bare link races it.
    expect(await screen.findByRole("link", { name: "Apps 7" })).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: "Nodes 4" })).toBeInTheDocument();
  });

  /**
   * The lower half of the nav is generated from `/api/v1/kinds`, so a custom kind
   * registered at runtime is browsable without a UI change. `Widget` is not a built-in.
   */
  it("lists kinds it has no hand-built page for, including custom ones", async () => {
    mockApi();
    render();

    const widget = await screen.findByRole("link", { name: "Widget 5" });
    expect(widget).toHaveAttribute("href", "/r/widgets");
    expect(screen.getByRole("link", { name: /Config/ })).toHaveAttribute("href", "/r/configs");
  });

  /** Apps and Nodes have real pages; listing them again under Resources would be two
   *  links to different views of the same kind. */
  it("does not list a kind twice", async () => {
    mockApi();
    render();

    await screen.findByRole("link", { name: /Widget/ });
    expect(screen.queryByRole("link", { name: /^App/ })).not.toHaveAttribute("href", "/r/apps");
    expect(screen.getAllByRole("link", { name: /Nodes/ })).toHaveLength(1);
  });

  /**
   * Services, Ingresses and NetworkPolicies live on one Networking page, so none of them
   * may also appear as a generated Resources link — that would be two nav entries
   * pointing at different views of the same objects.
   */
  it("routes networking kinds to the Networking page, not generic ones", async () => {
    mockApi({
      "/api/v1/kinds": {
        body: [
          ...KINDS,
          { kind: "Service", apiVersion: "core/v1", namespaced: true, plural: "services" },
          { kind: "Ingress", apiVersion: "core/v1", namespaced: true, plural: "ingresses" },
          {
            kind: "NetworkPolicy",
            apiVersion: "core/v1",
            namespaced: true,
            plural: "networkpolicies",
          },
        ],
      },
    });
    render();

    expect(await screen.findByRole("link", { name: /Networking/ })).toHaveAttribute(
      "href",
      "/networking",
    );
    // Asserted on hrefs rather than names: `queryByRole(...)` returns null when absent,
    // and `expect(null).not.toHaveAttribute` throws rather than passing.
    const hrefs = screen.getAllByRole("link").map((a) => a.getAttribute("href"));
    for (const plural of ["services", "ingresses", "networkpolicies"]) {
      expect(hrefs).not.toContain(`/r/${plural}`);
    }
  });

  /** The wordmark is a link home, and carries an accessible name. */
  it("has a brand that goes back to the overview", async () => {
    mockApi();
    render();
    const brand = await screen.findByRole("link", { name: /fleet/i });
    expect(brand).toHaveAttribute("href", "/");
  });

  /** An open cluster has no token, so "Sign out" would be a control that does nothing. */
  it("offers sign-out only when there is a token", async () => {
    mockApi();
    render();
    expect(await screen.findByText("no auth")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Sign out" })).not.toBeInTheDocument();
  });

  it("labels the session and signs out when there is one", async () => {
    setToken("flt_viewer_abc_secret");
    mockApi();
    const onSignOut = render();

    expect(await screen.findByText("viewer")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
    expect(onSignOut).toHaveBeenCalled();
  });

  /**
   * A namespace-scoped tenant is refused the cluster rollup by design. The nav has to
   * keep working without badges rather than breaking the whole shell.
   */
  it("still renders when the rollup is forbidden", async () => {
    mockApi({ "/api/v1/summary": { body: { error: "forbidden" }, status: 403 } });
    render();

    const apps = await screen.findByRole("link", { name: "Apps" });
    expect(apps).toBeInTheDocument();
    expect(apps).not.toHaveTextContent("7");
    expect(screen.getByText("page body")).toBeInTheDocument();
  });
});
