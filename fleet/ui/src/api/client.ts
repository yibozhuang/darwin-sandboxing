// SPDX-License-Identifier: MIT

/**
 * The REST client. Same-origin: the control plane serves this page and the API, so
 * there is no base URL to configure and no CORS to negotiate.
 *
 * **Read-only.** There is no create, replace or delete here, deliberately — the
 * dashboard observes the cluster and `fleet` changes it. Keeping the verbs out of the
 * client (rather than out of the UI only) means a page cannot mutate by accident, and
 * the absence is visible to anyone reading this file. See fleet/docs/ui.md.
 */
import { getToken } from "@/auth/session";
import type { KindInfo, ObjectList, ObjectOf, Summary } from "./types";

/**
 * A failed request: either a non-2xx response carrying the server's `{ "error": … }`,
 * or a transport failure that never reached one (status 0).
 */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = "ApiError";
  }

  /** No credential, or one the server doesn't know. The UI shows the login screen. */
  get isUnauthorized(): boolean {
    return this.status === 401;
  }

  /** Authenticated but not permitted — a viewer mutating, a tenant reading cluster data. */
  get isForbidden(): boolean {
    return this.status === 403;
  }

  /** The request never reached a control plane at all. */
  get isUnreachable(): boolean {
    return this.status === 0;
  }

  /**
   * The control plane is OLDER than this dashboard and does not have the endpoint.
   *
   * It reports itself in a roundabout way: an unknown path under `/api/v1/` falls
   * through to the generic `/api/v1/{plural}` route, which answers 404 `unknown kind
   * '<path>'`. So a missing endpoint is indistinguishable from a missing *kind* except
   * by knowing which one you asked for — hence this, rather than making every caller
   * parse that string.
   */
  get isMissingEndpoint(): boolean {
    return this.status === 404 && /^unknown kind '/.test(this.message);
  }
}

export function authHeaders(): HeadersInit {
  const token = getToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, {
      ...init,
      headers: { ...authHeaders(), ...(init?.headers ?? {}) },
    });
  } catch (cause) {
    // `fetch` rejects — rather than resolving with a status — when nothing answered:
    // the control plane is down, the dev proxy has no target, DNS failed. The browser
    // deliberately gives no detail ("Failed to fetch"), so say something a person can
    // act on instead of passing that through.
    throw new ApiError(
      0,
      `Cannot reach the control plane at ${window.location.origin}. Is it running, and is this page pointed at it?`,
      { cause },
    );
  }
  if (!res.ok) throw new ApiError(res.status, await errorMessage(res));
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

/**
 * The server sends `{ "error": … }` on failure — but not for every failure (a proxy or
 * a TLS-terminating front end in the path can return anything). Fall back to the status
 * text rather than throwing a JSON parse error over the top of the real problem.
 */
async function errorMessage(res: Response): Promise<string> {
  try {
    const body = (await res.json()) as { error?: string };
    if (body.error) return body.error;
  } catch {
    /* not JSON */
  }
  return res.statusText || `HTTP ${res.status}`;
}

export interface ListOptions {
  namespace?: string;
  /** Cap the response size. Bounds the response, not the server's scan — see api.md. */
  limit?: number;
  /** Resume token from a previous page's `continue`. */
  continue?: string;
  /** Nodes only: include `status.allocated`. Costs a walk of every App's placement. */
  allocation?: boolean;
}

function listQuery(opts: ListOptions = {}): string {
  const q = new URLSearchParams();
  if (opts.namespace) q.set("namespace", opts.namespace);
  if (opts.limit != null) q.set("limit", String(opts.limit));
  if (opts.continue) q.set("continue", opts.continue);
  if (opts.allocation) q.set("allocation", "true");
  const s = q.toString();
  return s ? `?${s}` : "";
}

/**
 * Fill in anything an older control plane did not send.
 *
 * The generated types say every field of the rollup is required — and it is, of the
 * server this dashboard ships with. But `npm run dev` deliberately points at a *remote*
 * cluster, which may be older than the page: `busiest_nodes` did not exist before this
 * dashboard added it, so reading `.length` off it crashed the whole Overview.
 *
 * Tolerating that here, at the boundary where server data enters, is what keeps the
 * guard from having to be repeated in every component that touches a newer field — and
 * from being forgotten in the next one.
 */
function normalizeSummary(raw: Partial<Summary> | undefined): Summary {
  const zero = { cpu_cores: 0, memory_bytes: 0 };
  // Spread the server's response over the defaults, THEN repair any nested object it
  // sent partially. The order matters: an earlier version enumerated the fields it
  // returned, which made it an allowlist — and the first field added to the rollup after
  // that (`used`) was silently dropped on its way to the page, so a working measurement
  // looked like a missing one. A new field now reaches the UI whether or not this
  // function has heard of it.
  const merged: Summary = {
    nodes: { total: 0, ready: 0, not_ready: 0, unschedulable: 0 },
    apps: { total: 0, healthy: 0, degraded: 0 },
    replicas: { desired: 0, scheduled: 0, ready: 0, pending: 0 },
    sandboxes: 0,
    capacity: zero,
    allocated: zero,
    counts: {},
    degraded_apps: [],
    warnings: [],
    busiest_nodes: [],
    resource_version: 0,
    ...raw,
  };
  // Nested objects are replaced wholesale by the spread above, so a partial one from an
  // older server would arrive missing its own fields. `partial()` re-widens each to
  // "some of these keys" — without it the compiler sees the defaults as redundant, which
  // they are only when the server sent a complete object.
  const partial = <T>(v: T) => v as Partial<T>;
  merged.nodes = { total: 0, ready: 0, not_ready: 0, unschedulable: 0, ...partial(merged.nodes) };
  merged.apps = { total: 0, healthy: 0, degraded: 0, ...partial(merged.apps) };
  merged.replicas = {
    desired: 0,
    scheduled: 0,
    ready: 0,
    pending: 0,
    ...partial(merged.replicas),
  };
  merged.capacity = { ...zero, ...partial(merged.capacity) };
  merged.allocated = { ...zero, ...partial(merged.allocated) };
  return merged;
}

export const api = {
  /** The cluster rollup. One bounded response — see `fleet/docs/api.md`. */
  summary: async (): Promise<Summary> =>
    normalizeSummary(await request<Partial<Summary>>("/api/v1/summary")),

  /** Registered kinds, including any added at runtime by a ResourceDefinition. */
  kinds: () => request<KindInfo[]>("/api/v1/kinds"),

  version: () => request<{ version: string }>("/api/v1/version"),

  list: <P extends string>(plural: P, opts?: ListOptions) =>
    request<ObjectList<ObjectOf<P>>>(`/api/v1/${plural}${listQuery(opts)}`),

  /**
   * Every page of a list, followed to the end.
   *
   * `limit` here is the page size, not a total cap — the point is to keep any single
   * response small rather than to fetch less. Use plain `list` with a `limit` when you
   * genuinely only want the first N.
   */
  async listAll<P extends string>(
    plural: P,
    opts: ListOptions & { pageSize?: number } = {},
  ): Promise<ObjectList<ObjectOf<P>>> {
    const { pageSize = 500, ...rest } = opts;
    const items: ObjectOf<P>[] = [];
    let cursor: string | undefined;
    let last: ObjectList<ObjectOf<P>> | undefined;
    // A hard stop, so a server that kept handing back the same token could never spin
    // this into an infinite loop against the user's browser.
    for (let page = 0; page < 1000; page++) {
      const chunk: ObjectList<ObjectOf<P>> = await this.list(plural, {
        ...rest,
        limit: pageSize,
        ...(cursor ? { continue: cursor } : {}),
      });
      items.push(...chunk.items);
      last = chunk;
      if (!chunk.continue) break;
      cursor = chunk.continue;
    }
    // Drop `continue` rather than setting it undefined: the caller followed every
    // page, so there is no next one, and an explicit undefined is a different thing
    // from an absent field under `exactOptionalPropertyTypes`.
    const { continue: _followed, ...rest2 } = last as ObjectList<ObjectOf<P>>;
    return { ...rest2, items };
  },

  get: <P extends string>(
    plural: P,
    namespace: string,
    name: string,
    opts?: Pick<ListOptions, "allocation">,
  ) =>
    request<ObjectOf<P>>(
      `/api/v1/${plural}/${namespace}/${name}${opts?.allocation ? "?allocation=true" : ""}`,
    ),

  /**
   * One object of a cluster-scoped kind, by name.
   *
   * Cluster-scoped kinds are declared `namespaced: false`, which implies the empty
   * namespace — but nothing enforces that on the way in, and `Object::new` defaults the
   * namespace to `"default"`. So every Node a real agent registers is stored at
   * `default/<name>`, while a hand-written one may sit at `/<name>`. Reading only one of
   * those 404s on half the clusters in existence, which is precisely what a Node detail
   * page did.
   *
   * Try the one real agents produce first, then the one the registry implies. The second
   * request only happens on a miss.
   */
  async getClusterScoped<P extends string>(
    plural: P,
    name: string,
    opts?: Pick<ListOptions, "allocation">,
  ): Promise<ObjectOf<P>> {
    try {
      return await this.get(plural, "default", name, opts);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        return this.get(plural, "", name, opts);
      }
      throw err;
    }
  },

  /** Every replica's output, proxied by the control plane to the owning node. */
  logs: (namespace: string, name: string) =>
    fetch(`/api/v1/apps/${namespace}/${name}/logs`, { headers: authHeaders() }).then(
      async (res) => {
        if (!res.ok) throw new ApiError(res.status, await errorMessage(res));
        return res.text();
      },
    ),
};
