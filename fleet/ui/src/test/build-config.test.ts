// @vitest-environment node
// SPDX-License-Identifier: MIT

import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import config from "../../vite.config";

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, readFileSync: vi.fn(actual.readFileSync) };
});

beforeEach(() => {
  vi.clearAllMocks();
  vi.stubEnv("FLEET_SERVER", "");
  vi.stubEnv("FLEET_HOME", "/tmp/fleet-config-test");
  vi.mocked(readFileSync).mockReturnValue('server = "https://node-a.test:7070"');
  vi.spyOn(console, "log").mockImplementation(() => {});
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

it.each([
  ["build", "production"],
  ["serve", "test"],
] as const)("keeps local deployment configuration out of %s/%s", async (command, mode) => {
  const resolved = await config({ command, mode });
  expect(readFileSync).not.toHaveBeenCalled();
  expect(console.log).not.toHaveBeenCalled();
  expect(resolved.server?.proxy).toBeUndefined();
});

it("resolves the local proxy configuration when starting the development server", async () => {
  const resolved = await config({ command: "serve", mode: "development" });
  expect(readFileSync).toHaveBeenCalledWith("/tmp/fleet-config-test/config.toml", "utf8");
  expect(resolved.server?.proxy?.["/api"]).toMatchObject({ target: "https://node-a.test:7070" });
  expect(console.log).toHaveBeenCalledWith(expect.stringContaining("https://node-a.test:7070"));
});
