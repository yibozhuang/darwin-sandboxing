// SPDX-License-Identifier: MIT

import { afterEach, describe, expect, it, vi } from "vitest";
import { act, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/render";
import { onlineManager } from "@tanstack/react-query";
import App from "./App";
import { getToken, setToken } from "@/auth/session";

/** Answers `/api/v1/version` with `status`, and everything else with an empty list. */
function mockProbe(status: number, onCall?: (init?: RequestInit) => void) {
  const fetchMock = vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
    // No browser login (BFF) configured in these tests — `/auth/me` 404s, so the app
    // takes the paste-a-token path. The session/anonymous paths are covered separately.
    if (url.startsWith("/auth/me")) return new Response("", { status: 404 });
    if (url.startsWith("/api/v1/version")) {
      onCall?.(init);
      return new Response(
        JSON.stringify(status === 200 ? { version: "0.1.12" } : { error: "unauthorized" }),
        { status, headers: { "content-type": "application/json" } },
      );
    }
    if (url.includes("watch=true")) return new Response(new ReadableStream());
    // The shell and the Overview both read the rollup, so it needs a real shape — a
    // bare list here would crash the page rather than test the auth gate.
    // `/api/v1/kinds` returns a bare array, not the list envelope every other
    // collection uses.
    if (url.startsWith("/api/v1/kinds")) {
      return new Response(JSON.stringify([]), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    const body = url.startsWith("/api/v1/summary")
      ? {
          nodes: { total: 0, ready: 0, not_ready: 0, unschedulable: 0 },
          apps: { total: 0, healthy: 0, degraded: 0 },
          replicas: { desired: 0, scheduled: 0, ready: 0, pending: 0 },
          sandboxes: 0,
          capacity: { cpu_cores: 0, memory_bytes: 0 },
          allocated: { cpu_cores: 0, memory_bytes: 0 },
          counts: {},
          degraded_apps: [],
          warnings: [],
          resource_version: 0,
        }
      : { kind: "List", apiVersion: "core/v1", items: [], resource_version: 0 };
    return new Response(JSON.stringify(body), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

afterEach(() => {
  vi.unstubAllGlobals();
  setToken(null);
});

describe("authentication gate", () => {
  /**
   * The bug this exists for: TanStack can PAUSE a failing query, leaving `status` at
   * "pending" and `error` null indefinitely. Keyed on `isPending` alone, the entire app
   * parked on "Connecting…" in the top-left corner with no way out — the one screen with
   * no navigation to escape to.
   */
  it("does not park on 'connecting' when the query layer pauses the probe", async () => {
    // The real condition: TanStack believes the page is offline and PAUSES the query
    // before it ever runs — `status` stays "pending", and `error` AND `failureReason`
    // are both null. Nothing about the query says it will never resolve, which is
    // exactly why keying on `isPending` parked the whole app.
    onlineManager.setOnline(false);
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async () =>
        new Response(JSON.stringify({ version: "0.1.13" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      ),
    );
    try {
      renderWithProviders(<App />);
      await waitFor(
        () =>
          expect(screen.queryByText(/Connecting to the control plane/)).not.toBeInTheDocument(),
        { timeout: 10_000 },
      );
    } finally {
      onlineManager.setOnline(true);
    }
  }, 15_000);

  /** While it genuinely is connecting, it says so — and admits when that is taking too
   *  long, since this screen has no navigation to escape to. */
  it("explains a slow connection instead of spinning silently", async () => {
    vi.useFakeTimers();
    // A probe that never settles at all.
    vi.stubGlobal("fetch", vi.fn().mockImplementation(() => new Promise(() => {})));
    renderWithProviders(<App />);

    expect(screen.getByText(/Connecting to the control plane/)).toBeInTheDocument();
    await act(async () => {
      vi.advanceTimersByTime(6000);
    });
    expect(screen.getByText(/Still waiting/)).toBeInTheDocument();
    vi.useRealTimers();
  });

  /**
   * The check is a real request, not "is a token present". A cluster with no tokens
   * configured is open, and a stale token is indistinguishable from a good one until
   * the server says otherwise.
   */
  it("goes straight to the dashboard on an open cluster", async () => {
    mockProbe(200);
    renderWithProviders(<App />);

    expect(await screen.findByRole("heading", { name: /No nodes have joined/ })).toBeInTheDocument();
    expect(screen.queryByLabelText("API token")).not.toBeInTheDocument();
  });

  it("shows the login screen when the API answers 401", async () => {
    mockProbe(401);
    renderWithProviders(<App />);

    expect(await screen.findByLabelText("API token")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Connect" })).toBeInTheDocument();
  });

  /** A bearer token is not a website password and must not land in the browser's saved
   *  credential store, nor be readable over someone's shoulder. */
  it("masks the token field and keeps it out of autofill", async () => {
    mockProbe(401);
    renderWithProviders(<App />);

    const field = await screen.findByLabelText("API token");
    expect(field).toHaveAttribute("type", "password");
    expect(field).toHaveAttribute("autocomplete", "off");
  });

  it("stores a submitted token and sends it as a bearer header", async () => {
    const seen: (RequestInit | undefined)[] = [];
    mockProbe(401, (init) => seen.push(init));
    renderWithProviders(<App />);

    await userEvent.type(await screen.findByLabelText("API token"), "flt_admin_abc_secret");
    await userEvent.click(screen.getByRole("button", { name: "Connect" }));

    await waitFor(() => expect(getToken()).toBe("flt_admin_abc_secret"));
    await waitFor(() =>
      expect(
        seen.some(
          (init) =>
            (init?.headers as Record<string, string> | undefined)?.Authorization ===
            "Bearer flt_admin_abc_secret",
        ),
      ).toBe(true),
    );
  });

  it("ignores an empty submission rather than storing a blank token", async () => {
    mockProbe(401);
    renderWithProviders(<App />);

    await userEvent.click(await screen.findByRole("button", { name: "Connect" }));
    expect(getToken()).toBeNull();
    expect(screen.getByLabelText("API token")).toBeInTheDocument();
  });

  /** A 401 with a token already stored means that token was refused — say so, rather
   *  than showing an identical blank form the user has no reason to fill differently. */
  it("says a stored token was refused", async () => {
    setToken("flt_admin_stale_secret");
    mockProbe(401);
    renderWithProviders(<App />);

    expect(await screen.findByText("That token was refused.")).toBeInTheDocument();
  });

  /** Every cached response belongs to the previous credential — including the empty
   *  one. Keeping it would show one token's data to the next. */
  it("does not surface a 401 as a broken dashboard", async () => {
    mockProbe(401);
    renderWithProviders(<App />);

    await screen.findByLabelText("API token");
    expect(screen.queryByRole("heading", { name: /No nodes have joined/ })).not.toBeInTheDocument();
  });

  /**
   * Browser login (the BFF) is configured but there is no session yet: the app must hand
   * off to the control plane's `/auth/login`, never show the paste-a-token screen.
   */
  it("redirects to the OIDC login when a session is configured but absent", async () => {
    const assign = vi.fn();
    const original = window.location;
    Object.defineProperty(window, "location", { configurable: true, value: { assign } });
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: string) => {
        if (url.startsWith("/auth/me"))
          return new Response(JSON.stringify({ error: "not logged in" }), {
            status: 401,
            headers: { "content-type": "application/json" },
          });
        return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
      }),
    );
    try {
      renderWithProviders(<App />);
      await waitFor(() => expect(assign).toHaveBeenCalledWith("/auth/login"));
      expect(screen.queryByLabelText("API token")).not.toBeInTheDocument();
    } finally {
      Object.defineProperty(window, "location", { configurable: true, value: original });
    }
  });

  /** A valid session cookie: `/auth/me` answers 200, and the app goes straight in with no
   *  token screen — the cookie rides along on every same-origin request. */
  it("goes straight to the dashboard with a valid session cookie", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: string) => {
        if (url.startsWith("/auth/me"))
          return new Response(JSON.stringify({ user: "alice@example", role: "admin" }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        if (url.includes("watch=true")) return new Response(new ReadableStream());
        if (url.startsWith("/api/v1/kinds"))
          return new Response("[]", { status: 200, headers: { "content-type": "application/json" } });
        const body = url.startsWith("/api/v1/summary")
          ? {
              nodes: { total: 0, ready: 0, not_ready: 0, unschedulable: 0 },
              apps: { total: 0, healthy: 0, degraded: 0 },
              replicas: { desired: 0, scheduled: 0, ready: 0, pending: 0 },
              sandboxes: 0,
              capacity: { cpu_cores: 0, memory_bytes: 0 },
              allocated: { cpu_cores: 0, memory_bytes: 0 },
              counts: {},
              degraded_apps: [],
              warnings: [],
              resource_version: 0,
            }
          : { kind: "List", apiVersion: "core/v1", items: [], resource_version: 0 };
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }),
    );
    renderWithProviders(<App />);
    expect(
      await screen.findByRole("heading", { name: /No nodes have joined/ }),
    ).toBeInTheDocument();
    expect(screen.queryByLabelText("API token")).not.toBeInTheDocument();
    expect(screen.getByText("admin")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Sign out" })).toBeInTheDocument();
  });
});
