/**
 * The browser's half of fleet's bearer-token auth.
 *
 * The token lives in `sessionStorage`, not `localStorage`. Both are readable by any
 * script on the origin, so neither survives XSS — but `sessionStorage` is scoped to the
 * one tab and cleared when it closes, which bounds the damage of a shared or forgotten
 * machine. A cookie session would be better still (`HttpOnly` puts it out of reach of
 * script entirely), but that needs CSRF protection on every mutating verb, which is a
 * server-side change; see fleet/docs/ui.md.
 *
 * The token is never put in a URL: query strings land in server logs, browser history,
 * and `Referer` headers. That rules out `EventSource` for watches — it cannot send an
 * `Authorization` header — which is why `watch.ts` reads the stream with `fetch`.
 */

const KEY = "fleet.token";

/** Roles the server encodes in a token: `flt_<role>_<ca-fingerprint>_<secret>`. */
export type Role = "admin" | "viewer" | "node" | "unknown";

let cached: string | null | undefined;

export function getToken(): string | null {
  if (cached === undefined) {
    try {
      cached = sessionStorage.getItem(KEY);
    } catch {
      cached = null; // storage disabled (private mode, embedded webview)
    }
  }
  return cached;
}

export function setToken(token: string | null): void {
  cached = token;
  try {
    if (token) sessionStorage.setItem(KEY, token);
    else sessionStorage.removeItem(KEY);
  } catch {
    /* in-memory only for this page load */
  }
}

/**
 * The role the token claims, read from its own prefix.
 *
 * Cosmetic only — it labels the session in the sidebar. It is **not** a security
 * boundary: the token is the client's own, so it can claim anything. Every real check
 * happens server-side, and the UI treats a 403 as the truth.
 */
export function roleOf(token: string | null): Role {
  const part = token?.split("_")[1];
  return part === "admin" || part === "viewer" || part === "node" ? part : "unknown";
}
