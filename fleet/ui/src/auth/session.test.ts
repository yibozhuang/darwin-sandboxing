// SPDX-License-Identifier: MIT

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { getToken, roleOf, setToken } from "./session";

// The module caches the token in a closure, so each test starts from a known state by
// writing through the setter rather than poking storage directly.
beforeEach(() => setToken(null));
afterEach(() => vi.unstubAllGlobals());

describe("token storage", () => {
  it("round-trips through sessionStorage", () => {
    setToken("flt_admin_abc_secret");
    expect(getToken()).toBe("flt_admin_abc_secret");
    expect(sessionStorage.getItem("fleet.token")).toBe("flt_admin_abc_secret");
  });

  /**
   * `sessionStorage`, not `localStorage`: both are readable by any script on the origin,
   * but session storage is scoped to the one tab and cleared when it closes, which
   * bounds the damage on a shared machine.
   */
  it("never writes to localStorage", () => {
    // Stubbed rather than read from the environment: this asserts the module's behaviour
    // (it must not reach for persistent storage) without depending on whether the test
    // DOM happens to provide a localStorage at all.
    const setItem = vi.fn();
    vi.stubGlobal("localStorage", { getItem: vi.fn(), setItem, removeItem: vi.fn() });

    setToken("flt_admin_abc_secret");
    expect(getToken()).toBe("flt_admin_abc_secret");
    expect(setItem).not.toHaveBeenCalled();
  });

  it("clears on sign-out", () => {
    setToken("flt_admin_abc_secret");
    setToken(null);
    expect(getToken()).toBeNull();
    expect(sessionStorage.getItem("fleet.token")).toBeNull();
  });

  /** Private mode and some embedded webviews throw on storage access. The dashboard has
   *  to keep working for the page's lifetime rather than crashing on load. */
  it("falls back to memory when storage throws", () => {
    setToken(null);
    vi.stubGlobal("sessionStorage", {
      getItem: () => {
        throw new Error("storage disabled");
      },
      setItem: () => {
        throw new Error("storage disabled");
      },
      removeItem: () => {
        throw new Error("storage disabled");
      },
    });

    expect(() => setToken("flt_admin_abc_secret")).not.toThrow();
    expect(getToken()).toBe("flt_admin_abc_secret"); // served from the in-memory cache
  });
});

describe("roleOf", () => {
  /** Tokens are shaped `flt_<role>_<ca-fingerprint>_<secret>`. */
  it("reads the role out of the token's own prefix", () => {
    expect(roleOf("flt_admin_1a2b3c4d5e6f7a8b_hZ9")).toBe("admin");
    expect(roleOf("flt_viewer_1a2b_x")).toBe("viewer");
    expect(roleOf("flt_node_1a2b_x")).toBe("node");
  });

  it("is 'unknown' for anything it does not recognise, including no token", () => {
    expect(roleOf(null)).toBe("unknown");
    expect(roleOf("")).toBe("unknown");
    expect(roleOf("garbage")).toBe("unknown");
    expect(roleOf("flt_superuser_1a2b_x")).toBe("unknown");
    // A namespace-scoped tenant token carries no distinct role segment; it is shaped
    // like an admin one and the server is what scopes it.
    expect(roleOf("flt_admin_1a2b_tenant")).toBe("admin");
  });

  /**
   * This is a label, not a gate. A caller can write any role into their own token, so
   * nothing may be authorized on it — and since the dashboard is read-only there is
   * nothing to authorize anyway. The secret must never be what is displayed.
   */
  it("never returns any part of the secret", () => {
    expect(roleOf("flt_admin_1a2b_SUPERSECRET")).not.toContain("SUPERSECRET");
  });
});
