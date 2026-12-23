// SPDX-License-Identifier: MIT

/**
 * Live updates over `GET /api/v1/{plural}?watch=true`, which is a Server-Sent Events
 * stream.
 *
 * **Why not `EventSource`.** The browser's built-in SSE client cannot send an
 * `Authorization` header. The usual workarounds are to put the token in the query
 * string — where it lands in server logs, browser history and `Referer` — or to move to
 * a cookie session, which drags CSRF protection onto every mutating verb. Neither is
 * worth it when SSE's wire format is a few lines to parse: `fetch` gives us the header,
 * an `AbortSignal`, and honest control over reconnection.
 *
 * The consumer contract is list-then-watch: take a snapshot with `resource_version`,
 * then apply every event after it. On a dropped connection we re-list rather than
 * resuming mid-stream — fleet's watch is a live tail with no historical replay, so a
 * fresh snapshot is the only way to close the gap the disconnect opened.
 */
import { authHeaders } from "./client";
import type { FleetObject, ObjectOf, WatchEvent } from "./types";

export interface WatchHandlers<T extends FleetObject> {
  /** A change arrived. */
  onEvent: (event: WatchEvent<T>) => void;
  /** The stream is up. Fires again after each successful reconnect. */
  onOpen?: () => void | Promise<void>;
  /** The stream dropped; a reconnect is scheduled. Not fatal. */
  onError?: (error: unknown) => void;
}

/** Reconnect backoff: quick first retry, then ease off, with jitter. */
function backoffMs(attempt: number): number {
  const base = Math.min(30_000, 500 * 2 ** attempt);
  // Jitter matters here: without it, a control plane restart makes every open dashboard
  // reconnect on the same schedule and hammer it in lockstep.
  return base * (0.5 + Math.random() * 0.5);
}

/**
 * Follow a kind until the returned function is called.
 *
 * Reconnects on its own. Errors are reported through `onError` rather than thrown —
 * a watch that dies silently is worse than one that says so and keeps trying.
 */
export function watchKind<P extends string>(
  plural: P,
  handlers: WatchHandlers<ObjectOf<P>>,
  opts: { namespace?: string } = {},
): () => void {
  const controller = new AbortController();
  let attempt = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let stopped = false;

  const url = () => {
    const q = new URLSearchParams({ watch: "true" });
    if (opts.namespace) q.set("namespace", opts.namespace);
    return `/api/v1/${plural}?${q}`;
  };

  async function connect(): Promise<void> {
    const res = await fetch(url(), {
      headers: { ...authHeaders(), accept: "text/event-stream" },
      signal: controller.signal,
    });
    if (!res.ok || !res.body) throw new Error(`watch ${plural}: HTTP ${res.status}`);

    try {
      await handlers.onOpen?.();
    } catch (err) {
      await res.body.cancel();
      throw err;
    }
    attempt = 0; // a connection that opened resets the backoff

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      // SSE frames are separated by a blank line. A chunk can split one anywhere, so
      // keep the trailing partial frame in the buffer for the next read.
      let sep: number;
      while ((sep = buffer.indexOf("\n\n")) !== -1) {
        const frame = buffer.slice(0, sep);
        buffer = buffer.slice(sep + 2);
        const payload = frame
          .split("\n")
          .filter((line) => line.startsWith("data:"))
          .map((line) => line.slice(5).trimStart())
          .join("\n");
        if (!payload) continue; // a comment or keep-alive frame
        try {
          handlers.onEvent(JSON.parse(payload) as WatchEvent<ObjectOf<P>>);
        } catch (err) {
          // One malformed frame must not kill a live stream.
          handlers.onError?.(err);
        }
      }
    }
    throw new Error(`watch ${plural}: stream ended`);
  }

  function loop(): void {
    if (stopped) return;
    connect().catch((err) => {
      if (stopped || controller.signal.aborted) return;
      handlers.onError?.(err);
      timer = setTimeout(loop, backoffMs(attempt++));
    });
  }

  loop();

  return () => {
    stopped = true;
    if (timer) clearTimeout(timer);
    controller.abort();
  };
}

/**
 * Apply a watch event to a list of objects, keyed by namespace/name.
 *
 * Returns a new array (React state), and preserves order by replacing in place rather
 * than removing and re-appending — a row must not jump to the bottom of the table every
 * time its status ticks.
 */
export function applyEvent<T extends FleetObject>(items: T[], event: WatchEvent<T>): T[] {
  const key = (o: T) => `${o.metadata.namespace}/${o.metadata.name}`;
  const k = key(event.object);
  const index = items.findIndex((o) => key(o) === k);

  if (event.type === "DELETED") {
    return index === -1 ? items : [...items.slice(0, index), ...items.slice(index + 1)];
  }
  if (index === -1) return [...items, event.object];
  const next = items.slice();
  next[index] = event.object;
  return next;
}
