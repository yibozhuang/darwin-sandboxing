// SPDX-License-Identifier: MIT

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

/**
 * Which login the control plane offers.
 *
 * When the control plane is configured with a browser login (the OIDC BFF), it runs the
 * whole sign-in server-side and the browser holds only an HttpOnly session cookie — the
 * token never touches script (see fleet/docs/ui.md). Where that isn't configured, the
 * dashboard falls back to the paste-a-token screen this module's token half serves.
 *
 *  - `"token"`     — no browser login; use the paste-a-token screen.
 *  - `"session"`   — a valid session cookie; already signed in.
 *  - `"anonymous"` — browser login exists but we are not signed in (→ redirect to it).
 */
export type AuthMode =
  | { kind: "token" }
  | { kind: "session"; user: string; role: Role }
  | { kind: "anonymous" };

/**
 * Ask `/auth/me` which mode applies: 404 → no BFF (`token`); 200 → signed in
 * (`session`); anything else (401/403) → BFF present but not signed in (`anonymous`).
 * A transport failure falls back to `token`, so the paste screen — and its clearer
 * "cannot reach the control plane" error — still appears rather than a blank redirect.
 */
export async function detectAuthMode(): Promise<AuthMode> {
  let res: Response;
  try {
    res = await fetch("/auth/me", { headers: { accept: "application/json" } });
  } catch {
    return { kind: "token" };
  }
  if (res.status === 404) return { kind: "token" };
  if (res.ok) {
    const body = (await res.json().catch(() => ({}))) as { user?: string; role?: string };
    return {
      kind: "session",
      user: body.user ?? "signed in",
      role: (body.role as Role) ?? "unknown",
    };
  }
  return { kind: "anonymous" };
}

/** Send the browser to the control plane's OIDC login (the BFF's `/auth/login`). */
export function startLogin(): void {
  window.location.assign("/auth/login");
}

/** Clear the server session, then return to the login. */
export async function endSession(): Promise<void> {
  try {
    await fetch("/auth/logout", { method: "POST" });
  } catch {
    /* even if the call fails, leave for the login screen */
  }
  window.location.assign("/auth/login");
}
