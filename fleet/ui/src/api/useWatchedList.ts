// SPDX-License-Identifier: MIT

/**
 * List-then-watch, as one hook.
 *
 * The snapshot goes through TanStack Query (so pages get caching, loading and error
 * states for free) and the watch stream writes straight into that same cache entry. One
 * source of truth: a component reads `data` and never has to reconcile two of them.
 *
 * The pairing is the contract fleet's API is built around — a list carries the
 * `resource_version` its snapshot was taken at, and the watch delivers everything after.
 * Polling instead would mean re-downloading every object on a timer, which is exactly
 * what stops working at 5000 nodes.
 */
import { useEffect, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type ListOptions } from "./client";
import { applyEvent, watchKind } from "./watch";
import type { ObjectList, ObjectOf } from "./types";

export type StreamState = "connecting" | "live" | "polling" | "reconnecting";

/**
 * How long to wait for the watch to establish before falling back to polling.
 *
 * A Server-Sent Events stream does not announce itself until its response headers
 * arrive, and some proxies hold those back until the first byte of the body — so on a
 * quiet cluster, behind such a proxy, the connection is fine but indistinguishable from
 * one that never opened. `npm run dev`'s proxy does exactly this, which left the badge
 * reading "connecting" forever on a healthy cluster.
 *
 * Rather than mislabel that as live (it may genuinely be broken) or leave it saying
 * "connecting" until the heat death of the universe, take the page off the stream and
 * poll instead — so the data is actually current — and say which mode it is in.
 */
const WATCH_GRACE_MS = 4_000;

/**
 * The failure a page should SHOW.
 *
 * `error` is only set once a query has exhausted its retry budget and settled — and a
 * query can sit short of that indefinitely: TanStack pauses a retrying fetch
 * (`fetchStatus: "paused"`) and, while paused, `error` stays null and `status` stays
 * `pending`. A page keyed on `error` alone therefore renders a loading state forever
 * against a control plane that is simply not running, which is exactly what it did.
 *
 * `failureReason` carries the last attempt's error throughout, so this reports the
 * problem as soon as one request has failed rather than when the retries give up. For
 * an operator that is also the better behaviour: the answer arrives immediately.
 */
export function loadError(q: { error: unknown; failureReason?: unknown }): unknown {
  return q.error ?? q.failureReason ?? null;
}

/** Usage is added on read. Stored watch events would overwrite those measurements. */
export function useUsageList<P extends "apps" | "nodes">(plural: P) {
  const query = useQuery({
    queryKey: ["usage", plural],
    queryFn: () => api.listAll(plural),
    // Allow five seconds per page on large clusters.
    refetchInterval: ({ state }) => 5_000 * Math.ceil((state.data?.items.length || 1) / 500),
  });
  return { items: query.data?.items ?? [], isPending: query.isPending, error: loadError(query) };
}

export interface WatchedList<T> {
  items: T[];
  isPending: boolean;
  error: unknown;
  /** Whether the live stream is currently up — surfaced so a page can say so. */
  stream: StreamState;
  resourceVersion: number;
}

export function useWatchedList<P extends string>(
  plural: P,
  opts: ListOptions & { enabled?: boolean } = {},
): WatchedList<ObjectOf<P>> {
  const queryClient = useQueryClient();
  const { enabled = true, ...listOpts } = opts;
  const [stream, setStream] = useState<StreamState>("connecting");
  // While the stream is not carrying updates, the snapshot query does the work.
  const polling = stream === "polling" || stream === "reconnecting";

  // The namespace is the only list option that changes what the watch should follow;
  // the rest (paging, allocation) only shape the snapshot.
  const namespace = listOpts.namespace;
  const key = [plural, namespace ?? "*"] as const;

  const query = useQuery({
    queryKey: key,
    // Follow every page: a partial first page would make the table lie about the
    // cluster, and the watch that follows only reports CHANGES — it would never fill
    // in the objects the snapshot skipped.
    queryFn: () => api.listAll(plural, listOpts),
    enabled,
    // Only while the stream is down: a working watch already delivers every change, and
    // polling on top of it would be pure duplicate traffic against the control plane.
    refetchInterval: polling ? 5_000 : false,
    refetchIntervalInBackground: true,
  });

  // The watch must not be torn down and rebuilt on every render, so the effect depends
  // only on identity — not on the options object, which is a fresh literal each time.
  const enabledRef = useRef(enabled);
  enabledRef.current = enabled;

  useEffect(() => {
    if (!enabled) return;
    // If the stream has not announced itself by now, stop waiting on it and poll.
    const grace = setTimeout(
      () => setStream((s) => (s === "connecting" ? "polling" : s)),
      WATCH_GRACE_MS,
    );
    let missed = false;
    const stop = watchKind(
      plural,
      {
        onOpen: async () => {
          // No replay. Keep incoming frames buffered until the gap is closed.
          if (missed) {
            await queryClient.refetchQueries({ queryKey: key, exact: true }, { throwOnError: true });
          }
          missed = false;
          setStream("live");
        },
        onError: () => {
          missed = true;
          setStream("reconnecting");
        },
        onEvent: (event) => {
          queryClient.setQueryData<ObjectList<ObjectOf<P>>>(key, (prev) =>
            prev ? { ...prev, items: applyEvent(prev.items, event) } : prev,
          );
        },
      },
      namespace ? { namespace } : {},
    );
    return () => {
      clearTimeout(grace);
      stop();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [plural, namespace, enabled, queryClient]);

  return {
    items: query.data?.items ?? [],
    isPending: query.isPending,
    error: loadError(query),
    stream,
    resourceVersion: query.data?.resource_version ?? 0,
  };
}

/**
 * One object, polled.
 *
 * `opts` takes the same read options a list does — notably `allocation`, which a Node's
 * own page needs. Omitting it there showed a node committing nothing while the list
 * showed it half full: the same object, two different answers.
 */
export function useObject<P extends string>(
  plural: P,
  namespace: string,
  name: string,
  opts: Pick<ListOptions, "allocation"> & {
    /** Resolve by name across both namespaces a cluster-scoped object can land in. */
    clusterScoped?: boolean;
  } = {},
) {
  return useQuery({
    queryKey: [plural, namespace, name, opts.allocation ?? false, opts.clusterScoped ?? false],
    queryFn: () =>
      opts.clusterScoped
        ? api.getClusterScoped(plural, name, opts)
        : api.get(plural, namespace, name, opts),
    // An object's own page is small and read often while an operator watches a rollout
    // land; a short poll is simpler here than a per-object watch and costs one GET.
    refetchInterval: 3_000,
  });
}
