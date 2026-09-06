// SPDX-License-Identifier: MIT

import { afterEach, describe, expect, it, vi } from "vitest";
import { applyEvent, watchKind } from "./watch";
import type { App, WatchEvent } from "./types";

function app(name: string, replicas = 1): App {
  return {
    apiVersion: "core/v1",
    kind: "App",
    metadata: { name, namespace: "default", resource_version: 1 },
    spec: { image: "x:1", replicas, resources: {} } as App["spec"],
  };
}

describe("applyEvent", () => {
  it("replaces in place so a row doesn't jump when its status ticks", () => {
    const items = [app("a"), app("b"), app("c")];
    const next = applyEvent(items, { type: "MODIFIED", object: app("b", 9) });

    expect(next.map((o) => o.metadata.name)).toEqual(["a", "b", "c"]);
    expect(next[1]?.spec?.replicas).toBe(9);
    expect(items[1]?.spec?.replicas).toBe(1); // the input is not mutated
  });

  it("appends an object it has not seen", () => {
    const next = applyEvent([app("a")], { type: "ADDED", object: app("b") });
    expect(next.map((o) => o.metadata.name)).toEqual(["a", "b"]);
  });

  it("removes on DELETED, and a delete for an unknown object is a no-op", () => {
    const items = [app("a"), app("b")];
    expect(applyEvent(items, { type: "DELETED", object: app("a") })).toHaveLength(1);
    // Identity is namespace AND name — two objects can share a name across namespaces.
    expect(applyEvent(items, { type: "DELETED", object: app("gone") })).toBe(items);
  });

  it("keys on namespace as well as name", () => {
    const other = app("a");
    other.metadata.namespace = "team-b";
    const next = applyEvent([app("a")], { type: "ADDED", object: other });
    expect(next).toHaveLength(2);
  });
});

/** A response whose body streams `chunks` — how the browser delivers SSE. */
function streamingResponse(chunks: string[]): Response {
  const encoder = new TextEncoder();
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const c of chunks) controller.enqueue(encoder.encode(c));
      controller.close();
    },
  });
  return new Response(body, { status: 200, headers: { "content-type": "text/event-stream" } });
}

describe("watchKind", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("sends the bearer token as a header, never in the URL", async () => {
    sessionStorage.setItem("fleet.token", "flt_admin_abc_secret");
    const fetchMock = vi.fn().mockResolvedValue(streamingResponse([]));
    vi.stubGlobal("fetch", fetchMock);

    const stop = watchKind("apps", { onEvent: () => {} });
    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalled());
    stop();

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).not.toContain("secret");
    expect((init.headers as Record<string, string>).Authorization).toBe(
      "Bearer flt_admin_abc_secret",
    );
  });

  /** The reason this doesn't use `EventSource`: we control the parse, so a frame split
   *  across two network chunks has to survive. */
  it("reassembles an event split across chunk boundaries", async () => {
    const event: WatchEvent<App> = { type: "ADDED", object: app("web") };
    const json = JSON.stringify(event);
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        streamingResponse([`data: ${json.slice(0, 12)}`, `${json.slice(12)}\n\n`]),
      ),
    );

    const seen: WatchEvent<App>[] = [];
    const stop = watchKind("apps", { onEvent: (e) => seen.push(e as WatchEvent<App>) });
    await vi.waitFor(() => expect(seen).toHaveLength(1));
    stop();

    expect(seen[0]?.type).toBe("ADDED");
    expect(seen[0]?.object.metadata.name).toBe("web");
  });

  it("delivers several events arriving in one chunk", async () => {
    const frame = (n: string) =>
      `data: ${JSON.stringify({ type: "ADDED", object: app(n) })}\n\n`;
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(streamingResponse([frame("a") + frame("b") + frame("c")])),
    );

    const seen: WatchEvent<App>[] = [];
    const stop = watchKind("apps", { onEvent: (e) => seen.push(e as WatchEvent<App>) });
    await vi.waitFor(() => expect(seen).toHaveLength(3));
    stop();
    expect(seen.map((e) => e.object.metadata.name)).toEqual(["a", "b", "c"]);
  });

  /** One bad frame must not take down a live stream. */
  it("reports a malformed frame and keeps reading", async () => {
    const good = `data: ${JSON.stringify({ type: "ADDED", object: app("ok") })}\n\n`;
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(streamingResponse([`data: {not json\n\n`, good])),
    );

    const seen: WatchEvent<App>[] = [];
    const errors: unknown[] = [];
    const stop = watchKind("apps", {
      onEvent: (e) => seen.push(e as WatchEvent<App>),
      onError: (e) => errors.push(e),
    });
    await vi.waitFor(() => expect(seen).toHaveLength(1));
    stop();

    expect(errors.length).toBeGreaterThanOrEqual(1);
    expect(seen[0]?.object.metadata.name).toBe("ok");
  });

  it("stops for good once the returned function is called", async () => {
    const fetchMock = vi.fn().mockResolvedValue(streamingResponse([]));
    vi.stubGlobal("fetch", fetchMock);

    const stop = watchKind("apps", { onEvent: () => {} });
    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    stop();

    // The stream ended, which normally schedules a reconnect. After stop() it must not.
    await new Promise((r) => setTimeout(r, 700));
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
