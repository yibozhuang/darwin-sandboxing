// SPDX-License-Identifier: MIT

import { describe, expect, it } from "vitest";
import { appReady, createdAt, type App, type FleetObject } from "./types";

function app(replicas: number | undefined, ready: number | undefined): App {
  return {
    apiVersion: "core/v1",
    kind: "App",
    metadata: { name: "web", namespace: "default", resource_version: 1 },
    ...(replicas == null
      ? {}
      : { spec: { image: "web:1", replicas, resources: {} } as App["spec"] }),
    ...(ready == null ? {} : { status: { replicas, readyReplicas: ready } as App["status"] }),
  };
}

describe("appReady", () => {
  it("reports ready over desired", () => {
    expect(appReady(app(3, 2))).toEqual({ ready: 2, desired: 3, healthy: false });
    expect(appReady(app(3, 3))).toEqual({ ready: 3, desired: 3, healthy: true });
  });

  /** An App the scheduler has never touched has no status at all. Treating that as
   *  healthy would report a fully-pending App as fine. */
  it("is not healthy when there is no status yet", () => {
    const fresh = appReady(app(3, undefined));
    expect(fresh).toEqual({ ready: 0, desired: 3, healthy: false });
  });

  /** Zero desired replicas is a scaled-to-zero App, not a healthy one — otherwise every
   *  App with nothing running would read green. */
  it("does not call a zero-replica app healthy", () => {
    expect(appReady(app(0, 0)).healthy).toBe(false);
  });

  /** More ready than desired happens mid-scale-down. It is still healthy. */
  it("handles ready above desired during a scale-down", () => {
    expect(appReady(app(1, 3)).healthy).toBe(true);
  });
});

describe("createdAt", () => {
  const withMeta = (meta: Partial<FleetObject["metadata"]>): FleetObject => ({
    apiVersion: "core/v1",
    kind: "App",
    metadata: { name: "x", namespace: "default", resource_version: 0, ...meta },
  });

  it("parses the unix-seconds string the store stamps", () => {
    expect(createdAt(withMeta({ creation_timestamp: "1751587200" }))).toBe(1751587200);
  });

  /**
   * The trap this function exists for. The wire field is snake_case
   * `creation_timestamp`, and the earlier dashboard read `creationTimestamp` — which is
   * `undefined` on every object, so the Age column was silently blank for everything.
   * Reading the camelCase key must produce 0, not a plausible-looking number.
   */
  it("does not read the camelCase spelling", () => {
    const camel = withMeta({}) as FleetObject & { metadata: Record<string, unknown> };
    camel.metadata.creationTimestamp = "1751587200";
    expect(createdAt(camel)).toBe(0);
  });

  it("returns 0 rather than NaN for a missing or unparseable stamp", () => {
    expect(createdAt(withMeta({}))).toBe(0);
    expect(createdAt(withMeta({ creation_timestamp: "" }))).toBe(0);
    expect(createdAt(withMeta({ creation_timestamp: "not-a-date" }))).toBe(0);
    // RFC 3339 is NOT the format the store uses; parsing it must fail loudly (0) rather
    // than yield a garbage epoch.
    expect(createdAt(withMeta({ creation_timestamp: "2026-07-04T00:00:00Z" }))).toBe(0);
  });
});
