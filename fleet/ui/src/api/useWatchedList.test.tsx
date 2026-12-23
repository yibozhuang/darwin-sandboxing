// SPDX-License-Identifier: MIT

import { afterEach, describe, expect, it, vi } from "vitest";
import { renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { loadError, useWatchedList } from "./useWatchedList";
import type { App, ObjectList, WatchEvent } from "./types";

function app(name: string, replicas = 1): App {
  return {
    apiVersion: "core/v1",
    kind: "App",
    metadata: { name, namespace: "default", resource_version: 1 },
    spec: { image: "x:1", replicas, resources: {} } as App["spec"],
  };
}

function list(items: App[], next?: string): ObjectList {
  return {
    kind: "AppList",
    apiVersion: "core/v1",
    items: items as never,
    resource_version: 42,
    ...(next ? { continue: next } : {}),
  };
}

function wrapper({ children }: { children: ReactNode }) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
}

/**
 * A control surface for the watch stream: the hook's `fetch` gets a snapshot for the
 * list call and a hand-fed stream for the watch call, so a test can push events at it.
 */
function mockCluster(snapshot: ObjectList, pages: ObjectList[] = []) {
  let controller: ReadableStreamDefaultController<Uint8Array> | undefined;
  const encoder = new TextEncoder();
  const remaining = [...pages];

  const fetchMock = vi.fn().mockImplementation(async (url: string) => {
    if (url.includes("watch=true")) {
      const body = new ReadableStream<Uint8Array>({
        start(c) {
          controller = c;
        },
      });
      return new Response(body, { status: 200 });
    }
    const page = remaining.shift() ?? snapshot;
    return new Response(JSON.stringify(page), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  });
  vi.stubGlobal("fetch", fetchMock);

  return {
    fetchMock,
    async push(event: WatchEvent<App>) {
      await waitFor(() => expect(controller).toBeDefined());
      controller!.enqueue(encoder.encode(`data: ${JSON.stringify(event)}\n\n`));
    },
    drop() {
      controller?.close();
    },
  };
}

afterEach(() => vi.unstubAllGlobals());

/**
 * The bug this exists for: a query that fails can sit in `pending` with `error` still
 * null — TanStack pauses a retrying fetch — so a page keyed on `error` alone renders a
 * loading state forever against a control plane that is not running.
 */
describe("loadError", () => {
  it("prefers the settled error", () => {
    const e = new Error("settled");
    expect(loadError({ error: e, failureReason: new Error("attempt") })).toBe(e);
  });

  it("falls back to the last attempt's failure while still retrying", () => {
    const attempt = new Error("attempt");
    expect(loadError({ error: null, failureReason: attempt })).toBe(attempt);
  });

  it("is null when nothing has failed", () => {
    expect(loadError({ error: null, failureReason: null })).toBeNull();
    expect(loadError({ error: null })).toBeNull();
  });
});

describe("useWatchedList", () => {
  it("returns the snapshot, then opens a watch on the same kind", async () => {
    const cluster = mockCluster(list([app("web"), app("api")]));
    const { result } = renderHook(() => useWatchedList("apps"), { wrapper });

    await waitFor(() => expect(result.current.items).toHaveLength(2));
    expect(result.current.resourceVersion).toBe(42);

    const urls = cluster.fetchMock.mock.calls.map((c) => String(c[0]));
    expect(urls.some((u) => u.startsWith("/api/v1/apps") && !u.includes("watch"))).toBe(true);
    expect(urls.some((u) => u.includes("/api/v1/apps?watch=true"))).toBe(true);
  });

  /** The whole point of watching: a change lands without another list. */
  it("applies a MODIFIED event into the same data the page reads", async () => {
    const cluster = mockCluster(list([app("web", 1)]));
    const { result } = renderHook(() => useWatchedList("apps"), { wrapper });
    await waitFor(() => expect(result.current.items).toHaveLength(1));

    await cluster.push({ type: "MODIFIED", object: app("web", 9) });

    await waitFor(() => expect(result.current.items[0]?.spec?.replicas).toBe(9));
    // Still one object, still no second list call.
    expect(result.current.items).toHaveLength(1);
    const lists = cluster.fetchMock.mock.calls
      .map((c) => String(c[0]))
      .filter((u) => !u.includes("watch=true"));
    expect(lists).toHaveLength(1);
  });

  it("adds and removes objects as they appear and go", async () => {
    const cluster = mockCluster(list([app("web")]));
    const { result } = renderHook(() => useWatchedList("apps"), { wrapper });
    await waitFor(() => expect(result.current.items).toHaveLength(1));

    await cluster.push({ type: "ADDED", object: app("api") });
    await waitFor(() => expect(result.current.items).toHaveLength(2));

    await cluster.push({ type: "DELETED", object: app("web") });
    await waitFor(() => expect(result.current.items).toHaveLength(1));
    expect(result.current.items[0]?.metadata.name).toBe("api");
  });

  /**
   * A stream that never announces itself is indistinguishable from one that opened but
   * has nothing to say — some proxies withhold the response headers until the first byte
   * of the body, which is what left the badge reading "connecting" forever on a healthy
   * cluster. After a grace period the page stops waiting and polls, so the data is
   * actually current, and says which mode it is in.
   */
  it("falls back to polling when the stream never announces itself", async () => {
    // The accurate simulation: a proxy that withholds the response HEADERS means the
    // `fetch` promise itself never settles — the client cannot even tell the request was
    // accepted. (A response that resolves with a silent body would report as live, and
    // correctly so: the headers arrived.)
    const fetchMock = vi.fn().mockImplementation((url: string) => {
      if (url.includes("watch=true")) return new Promise<Response>(() => {});
      return Promise.resolve(
        new Response(JSON.stringify(list([app("web")])), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    const { result } = renderHook(() => useWatchedList("apps"), { wrapper });
    await waitFor(() => expect(result.current.items).toHaveLength(1));

    await waitFor(() => expect(result.current.stream).toBe("polling"), { timeout: 8000 });

    // And it really is polling: the snapshot is re-fetched rather than the page sitting
    // on data that can no longer change.
    const lists = () =>
      fetchMock.mock.calls.map((c) => String(c[0])).filter((u) => !u.includes("watch=true"));
    const before = lists().length;
    await waitFor(() => expect(lists().length).toBeGreaterThan(before), { timeout: 9000 });
  }, 20_000);

  /** An operator staring at a still table needs to tell "nothing is changing" from
   *  "we stopped being told". */
  it("refreshes the snapshot before reporting live after a short disconnect", async () => {
    const cluster = mockCluster(list([app("new")]), [list([app("old")])]);
    const { result } = renderHook(() => useWatchedList("apps"), { wrapper });

    expect(result.current.stream).toBe("connecting");
    await waitFor(() => expect(result.current.stream).toBe("live"));

    expect(result.current.items[0]?.metadata.name).toBe("old");
    cluster.drop();
    await waitFor(() => expect(result.current.stream).toBe("reconnecting"));
    await waitFor(() => expect(result.current.stream).toBe("live"));
    expect(result.current.items[0]?.metadata.name).toBe("new");
  });

  /** A partial snapshot would make the table lie, and the watch only reports CHANGES —
   *  it would never fill in what the first page skipped. */
  it("follows every page of the snapshot before watching", async () => {
    mockCluster(list([app("c")]), [
      list([app("a"), app("b")], "default/b"),
      list([app("c")]),
    ]);
    const { result } = renderHook(() => useWatchedList("apps"), { wrapper });

    await waitFor(() => expect(result.current.items).toHaveLength(3));
    expect(result.current.items.map((o) => o.metadata.name)).toEqual(["a", "b", "c"]);
  });

  it("passes allocation and namespace through to the request", async () => {
    const cluster = mockCluster(list([]));
    renderHook(() => useWatchedList("nodes", { allocation: true, namespace: "team-a" }), {
      wrapper,
    });

    const urls = () => cluster.fetchMock.mock.calls.map((c) => String(c[0]));
    await waitFor(() => expect(urls().some((u) => u.includes("allocation=true"))).toBe(true));
    // The watch is scoped to the same namespace, or it would stream other tenants'
    // changes into this page's data.
    await waitFor(() =>
      expect(
        urls().some((u) => u.includes("watch=true") && u.includes("namespace=team-a")),
      ).toBe(true),
    );
  });

  it("does not fetch at all when disabled", async () => {
    const cluster = mockCluster(list([]));
    renderHook(() => useWatchedList("apps", { enabled: false }), { wrapper });

    await new Promise((r) => setTimeout(r, 50));
    expect(cluster.fetchMock).not.toHaveBeenCalled();
  });

  /** Tearing the stream down on unmount is what stops a page left open in a background
   *  tab holding a connection open against the control plane forever. */
  it("closes the stream when the component goes away", async () => {
    const cluster = mockCluster(list([]));
    const { unmount, result } = renderHook(() => useWatchedList("apps"), { wrapper });
    await waitFor(() => expect(result.current.stream).toBe("live"));

    const before = cluster.fetchMock.mock.calls.length;
    unmount();
    await new Promise((r) => setTimeout(r, 100));
    // No reconnect after unmount.
    expect(cluster.fetchMock.mock.calls.length).toBe(before);
  });
});
