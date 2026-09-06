// SPDX-License-Identifier: MIT

import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api } from "./client";
import type { ObjectList } from "./types";

/**
 * A fresh Response per call. A `Response` body can only be read once, so a mock that
 * returns the same object twice fails the second read with "body already used" — which
 * looks like a client bug and isn't one.
 */
function jsonResponder(body: unknown, status = 200) {
  return () =>
    new Response(JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json" },
    });
}

function listPage(names: string[], next?: string): ObjectList {
  return {
    kind: "AppList",
    apiVersion: "core/v1",
    items: names.map((name) => ({
      apiVersion: "core/v1",
      kind: "App",
      metadata: { name, namespace: "default", resource_version: 1 },
    })),
    resource_version: 7,
    ...(next ? { continue: next } : {}),
  };
}

describe("the API client is read-only", () => {
  /**
   * The dashboard observes; `fleet` changes things. Enforcing that in the client rather
   * than only in the pages means a new page cannot mutate by accident — and this test
   * is what stops a write verb quietly reappearing.
   */
  it("exposes no verb that can change the cluster", () => {
    const surface = Object.keys(api);
    expect(surface.sort()).toEqual(
      ["get", "getClusterScoped", "kinds", "list", "listAll", "logs", "summary", "version"].sort(),
    );
    for (const forbidden of ["create", "replace", "remove", "update", "delete", "patch"]) {
      expect(surface).not.toContain(forbidden);
    }
  });

  it("issues only GETs", async () => {
    const fetchMock = vi.fn().mockImplementation(async () => jsonResponder(listPage([]))());
    vi.stubGlobal("fetch", fetchMock);

    await api.list("apps");
    await api.get("apps", "default", "web");
    await api.summary();
    await api.kinds();

    for (const call of fetchMock.mock.calls) {
      const init = call[1] as RequestInit | undefined;
      // `undefined` is a GET; anything else must say so explicitly, and nothing here does.
      expect(init?.method ?? "GET").toBe("GET");
    }
    vi.unstubAllGlobals();
  });
});

describe("paging", () => {
  afterEach(() => vi.unstubAllGlobals());

  /** A partial first page would make every table lie, and the watch that follows reports
   *  only CHANGES — it would never fill in what the snapshot skipped. */
  it("follows every page to the end", async () => {
    const fetchMock = vi
      .fn()
      .mockImplementationOnce(async () => jsonResponder(listPage(["a", "b"], "default/b"))())
      .mockImplementationOnce(async () => jsonResponder(listPage(["c", "d"], "default/d"))())
      .mockImplementationOnce(async () => jsonResponder(listPage(["e"]))());
    vi.stubGlobal("fetch", fetchMock);

    const result = await api.listAll("apps", { pageSize: 2 });

    expect(result.items.map((o) => o.metadata.name)).toEqual(["a", "b", "c", "d", "e"]);
    expect(fetchMock).toHaveBeenCalledTimes(3);
    // The last page carries no token, so the result must not advertise one.
    expect(result.continue).toBeUndefined();

    const urls = fetchMock.mock.calls.map((c) => String(c[0]));
    expect(urls[0]).toContain("limit=2");
    expect(urls[1]).toContain("continue=default%2Fb");
  });

  /** A server that kept returning the same token must not spin the browser forever. */
  it("gives up rather than looping on a server that never finishes", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async () => jsonResponder(listPage(["x"], "always-the-same"))()),
    );
    const result = await api.listAll("apps", { pageSize: 1 });
    expect(result.items.length).toBeLessThanOrEqual(1000);
  });
});

describe("errors", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("carries the server's message and status", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async () => jsonResponder({ error: "no such App" }, 404)()),
    );
    await expect(api.get("apps", "default", "nope")).rejects.toMatchObject({
      status: 404,
      message: "no such App",
    });
  });

  /** A proxy or TLS front end in the path can return a non-JSON body; that must not
   *  become a parse error thrown over the top of the real failure. */
  it("falls back to the status text when the body is not JSON", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async () => new Response("<html>502</html>", { status: 502 })),
    );
    const err = await api.summary().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).status).toBe(502);
  });

  /**
   * `fetch` REJECTS when nothing answered — the control plane is down, the dev proxy
   * has no target, DNS failed. The browser's own message is "Failed to fetch", which
   * tells an operator nothing, so the client replaces it with something actionable.
   */
  it("turns a transport failure into an actionable error, not 'Failed to fetch'", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));

    const err = (await api.summary().catch((e: unknown) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(0);
    expect(err.isUnreachable).toBe(true);
    expect(err.message).toMatch(/Cannot reach the control plane/);
    expect(err.message).not.toMatch(/Failed to fetch/);
    // The original is kept as the cause, so a real diagnosis is still possible.
    expect((err.cause as Error).message).toBe("Failed to fetch");
  });

  /**
   * Version skew has a confusing signature: an endpoint an older control plane lacks
   * falls through to the generic `/api/v1/{plural}` route, which answers
   * `unknown kind 'summary'` — a message about kinds, for a path that is not one.
   */
  it("recognises an endpoint an older control plane does not have", () => {
    const missing = new ApiError(404, "unknown kind 'summary'");
    expect(missing.isMissingEndpoint).toBe(true);

    // A genuinely unknown KIND looks identical, which is why only the caller knows
    // which it asked for — but neither is confused with any other failure.
    expect(new ApiError(404, "App 'default/web' not found").isMissingEndpoint).toBe(false);
    expect(new ApiError(500, "unknown kind 'summary'").isMissingEndpoint).toBe(false);
    expect(new ApiError(0, "Cannot reach the control plane").isMissingEndpoint).toBe(false);
  });

  it("classifies unauthorized and forbidden, which the UI treats differently", () => {
    expect(new ApiError(401, "x").isUnauthorized).toBe(true);
    expect(new ApiError(403, "x").isForbidden).toBe(true);
    expect(new ApiError(403, "x").isUnauthorized).toBe(false);
  });
});

describe("the rollup tolerates an older control plane", () => {
  afterEach(() => vi.unstubAllGlobals());

  /**
   * `npm run dev` points at a remote cluster that may predate this dashboard. When
   * `busiest_nodes` was added, reading `.length` off the missing field crashed the whole
   * Overview — a blank page, from one absent array.
   */
  it("fills in fields an older server does not send", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async () =>
        new Response(
          JSON.stringify({
            // A pre-`busiest_nodes` rollup, exactly as an older control plane answers.
            nodes: { total: 3, ready: 3, not_ready: 0, unschedulable: 0 },
            apps: { total: 2, healthy: 2, degraded: 0 },
            replicas: { desired: 4, scheduled: 4, ready: 4, pending: 0 },
            sandboxes: 4,
            capacity: { cpu_cores: 24, memory_bytes: 100 },
            allocated: { cpu_cores: 4, memory_bytes: 10 },
            counts: { apps: 2 },
            degraded_apps: [],
            warnings: [],
            resource_version: 9,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
      ),
    );

    const s = await api.summary();
    expect(s.busiest_nodes).toEqual([]);
    // Everything the older server DID send is preserved untouched.
    expect(s.nodes.total).toBe(3);
    expect(s.capacity.cpu_cores).toBe(24);
    expect(s.resource_version).toBe(9);
  });

  /**
   * The normalizer must not become an allowlist. It was one once: it enumerated the
   * fields it returned, so the next field added to the rollup (`used`) was silently
   * dropped between the server and the page — a working measurement that looked missing.
   */
  it("passes through fields it was never told about", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async () =>
        new Response(
          JSON.stringify({
            nodes: { total: 1, ready: 1, not_ready: 0, unschedulable: 0 },
            used: { cpu_percent: 946.8, memory_bytes: 1234, nodes_reporting: 3 },
            somethingAddedLater: { a: 1 },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
      ),
    );

    const s = (await api.summary()) as unknown as Record<string, unknown>;
    expect(s["used"]).toEqual({ cpu_percent: 946.8, memory_bytes: 1234, nodes_reporting: 3 });
    expect(s["somethingAddedLater"]).toEqual({ a: 1 });
    // …while still defaulting the parts that were absent.
    expect((s["replicas"] as Record<string, number>)["desired"]).toBe(0);
  });

  /** A rollup that is empty or malformed must still produce a renderable shape rather
   *  than something every component has to guard against. */
  it("survives a rollup with nothing in it", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async () =>
        new Response("{}", { status: 200, headers: { "content-type": "application/json" } }),
      ),
    );
    const s = await api.summary();
    expect(s.nodes.total).toBe(0);
    expect(s.degraded_apps).toEqual([]);
    expect(s.warnings).toEqual([]);
    expect(s.busiest_nodes).toEqual([]);
    expect(s.counts).toEqual({});
  });
});

describe("cluster-scoped reads", () => {
  afterEach(() => vi.unstubAllGlobals());

  /**
   * A Node registered by a real agent lands at `default/<name>` — `Object::new` defaults
   * the namespace and nothing overrides it — while a hand-written one sits at `/<name>`.
   * Reading only the second 404s against every real cluster, which is exactly what a
   * Node detail page did.
   */
  it("finds a node the agent registered under 'default'", async () => {
    const node = { apiVersion: "core/v1", kind: "Node", metadata: { name: "node-a.local", namespace: "default", resource_version: 1 } };
    const fetchMock = vi.fn().mockImplementation(async (url: string) =>
      url.startsWith("/api/v1/nodes/default/node-a.local")
        ? new Response(JSON.stringify(node), { status: 200, headers: { "content-type": "application/json" } })
        : new Response(JSON.stringify({ error: "not found" }), { status: 404, headers: { "content-type": "application/json" } }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const got = await api.getClusterScoped("nodes", "node-a.local");
    expect(got.metadata.name).toBe("node-a.local");
    // The namespaced path is tried FIRST, so the common case costs one request.
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("falls back to the empty namespace the kind registry implies", async () => {
    const node = { apiVersion: "core/v1", kind: "Node", metadata: { name: "node-a", namespace: "", resource_version: 1 } };
    const fetchMock = vi.fn().mockImplementation(async (url: string) =>
      url.startsWith("/api/v1/nodes//node-a")
        ? new Response(JSON.stringify(node), { status: 200, headers: { "content-type": "application/json" } })
        : new Response(JSON.stringify({ error: "not found" }), { status: 404, headers: { "content-type": "application/json" } }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const got = await api.getClusterScoped("nodes", "node-a");
    expect(got.metadata.name).toBe("node-a");
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  /** A node that genuinely does not exist must still report as missing, not hang on the
   *  fallback or report the first attempt's error. */
  it("reports a genuinely missing node once both are tried", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async () =>
        new Response(JSON.stringify({ error: "Node 'gone' not found" }), { status: 404, headers: { "content-type": "application/json" } }),
      ),
    );
    await expect(api.getClusterScoped("nodes", "gone")).rejects.toMatchObject({ status: 404 });
  });

  /** Anything that is not a 404 is a real failure and must not be retried as if the
   *  object were simply in the other namespace. */
  it("does not retry a non-404", async () => {
    const fetchMock = vi.fn().mockImplementation(async () =>
      new Response(JSON.stringify({ error: "forbidden" }), { status: 403, headers: { "content-type": "application/json" } }),
    );
    vi.stubGlobal("fetch", fetchMock);
    await expect(api.getClusterScoped("nodes", "x")).rejects.toMatchObject({ status: 403 });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});

describe("list query", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("sends allocation only when asked, since it costs the server a placement scan", async () => {
    const fetchMock = vi.fn().mockImplementation(async () => jsonResponder(listPage([]))());
    vi.stubGlobal("fetch", fetchMock);

    await api.list("nodes");
    await api.list("nodes", { allocation: true, namespace: "team-a", limit: 50 });

    const urls = fetchMock.mock.calls.map((c) => String(c[0]));
    expect(urls[0]).toBe("/api/v1/nodes");
    expect(urls[1]).toContain("allocation=true");
    expect(urls[1]).toContain("namespace=team-a");
    expect(urls[1]).toContain("limit=50");
  });
});
