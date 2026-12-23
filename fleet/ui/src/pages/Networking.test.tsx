// SPDX-License-Identifier: MIT

import { afterEach, describe, expect, it, vi } from "vitest";
import { screen } from "@testing-library/react";
import { renderWithProviders } from "@/test/render";
import { Networking } from "./Networking";
import type { Ingress, ObjectList, Service } from "@/api/types";

function list(items: unknown[]): ObjectList {
  return { kind: "List", apiVersion: "core/v1", items: items as never, resource_version: 1 };
}

function service(name: string, app: string, addresses: string[]): Service {
  return {
    apiVersion: "core/v1",
    kind: "Service",
    metadata: { name, namespace: "default", resource_version: 1 },
    spec: { app, ports: [8080] },
    status: { endpoints: addresses.map((address, i) => ({ replica: `${app}-${i}`, address })) },
  };
}

const INGRESS: Ingress = {
  apiVersion: "core/v1",
  kind: "Ingress",
  metadata: { name: "web-in", namespace: "default", resource_version: 1 },
  spec: { port: 9090, service: "web" },
};

function mockApi(routes: Record<string, unknown>) {
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation(async (url: string) => {
      if (url.includes("watch=true")) return new Response(new ReadableStream());
      const key = Object.keys(routes).find((k) => url.startsWith(k));
      return new Response(JSON.stringify(key ? routes[key] : list([])), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }),
  );
}

afterEach(() => vi.unstubAllGlobals());

describe("Networking", () => {
  it("shows a service, the app behind it, and where it actually resolves", async () => {
    mockApi({
      "/api/v1/services": list([service("web", "web", ["100.64.1.2:8080", "100.64.2.3:8080"])]),
      "/api/v1/ingresses": list([]),
    });
    renderWithProviders(<Networking />);

    // The service's own name and the App link both read "web"; the link is the one
    // that carries the navigation.
    expect(await screen.findByRole("link", { name: "web" })).toHaveAttribute(
      "href",
      "/apps/default/web",
    );
    expect(screen.getByText("2")).toBeInTheDocument();
    expect(screen.getByText("100.64.1.2:8080 100.64.2.3:8080")).toBeInTheDocument();
  });

  /**
   * A Service with no endpoints exists but nothing is behind it — no replica is passing
   * its health check. That is the failure this page is for, so it has to be loud rather
   * than an unremarkable zero.
   */
  it("flags a service with no ready backends", async () => {
    mockApi({
      "/api/v1/services": list([service("web", "web", [])]),
      "/api/v1/ingresses": list([]),
    });
    renderWithProviders(<Networking />);

    expect(await screen.findByText("no ready replicas")).toBeInTheDocument();
    expect(screen.getByText("0")).toHaveClass("text-bad");
  });

  it("lists ingresses with the external port and the service behind them", async () => {
    mockApi({
      "/api/v1/services": list([]),
      "/api/v1/ingresses": list([INGRESS]),
    });
    renderWithProviders(<Networking />);

    expect(await screen.findByText("web-in")).toBeInTheDocument();
    expect(screen.getByText(":9090")).toBeInTheDocument();
  });

  it("shows egress-only policies without implying an inbound restriction", async () => {
    mockApi({ "/api/v1/networkpolicies": list([
      { metadata: { name: "out" }, spec: { target: "web", allow_to: ["api"] } },
    ]) });
    renderWithProviders(<Networking />);
    expect(await screen.findByText("unrestricted")).toBeInTheDocument();
    expect(screen.getByText("api")).toBeInTheDocument();
    expect(screen.queryByText(/deny all inbound/)).not.toBeInTheDocument();
  });

  it("says nothing is exposed rather than showing an empty grid", async () => {
    mockApi({ "/api/v1/services": list([]), "/api/v1/ingresses": list([]) });
    renderWithProviders(<Networking />);

    expect(await screen.findByText("No services.")).toBeInTheDocument();
    expect(screen.getByText("Nothing is exposed outside the cluster.")).toBeInTheDocument();
  });
});
