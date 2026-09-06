// SPDX-License-Identifier: MIT

import { describe, expect, it } from "vitest";
import { toYaml } from "./yaml";

describe("toYaml", () => {
  it("renders a spec the way `fleet get -o yaml` would", () => {
    expect(toYaml({ image: "web:1", replicas: 2, ports: [8080] })).toBe(
      "image: web:1\nreplicas: 2\nports:\n  - 8080\n",
    );
  });

  it("keeps declaration order rather than sorting keys", () => {
    // Sorting would reorder a manifest away from how its author wrote it, which makes
    // it harder to compare against the file on disk.
    const out = toYaml({ zebra: 1, alpha: 2 });
    expect(out.indexOf("zebra")).toBeLessThan(out.indexOf("alpha"));
  });

  /** A status can repeat a value (the same node under several replicas). YAML anchors
   *  are correct but unreadable — a human wants the value, not `*ref_0`. */
  it("expands repeated values instead of emitting anchors", () => {
    const node = { name: "node-a" };
    const out = toYaml({ first: node, second: node });
    expect(out).not.toContain("*ref");
    expect(out).not.toContain("&ref");
    expect(out.match(/node-a/g)).toHaveLength(2);
  });

  it("handles the empty and scalar cases a generic page can hand it", () => {
    expect(toYaml({})).toBe("{}\n");
    expect(toYaml([])).toBe("[]\n");
    expect(toYaml(null)).toBe("null\n");
  });

  it("renders a nested placement map readably", () => {
    expect(toYaml({ placement: { "web-0": "node-a", "web-1": "node-b" } })).toBe(
      "placement:\n  web-0: node-a\n  web-1: node-b\n",
    );
  });
});
