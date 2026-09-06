// SPDX-License-Identifier: MIT

import { afterEach, describe, expect, it, vi } from "vitest";
import { formatAge, formatBytes, formatCores } from "./ui";

describe("formatBytes", () => {
  it("uses binary units, matching how capacity is reported", () => {
    expect(formatBytes(1024)).toBe("1.0 KiB");
    expect(formatBytes(1024 ** 3)).toBe("1.0 GiB");
    expect(formatBytes(16 * 1024 ** 3)).toBe("16 GiB");
    expect(formatBytes(1.5 * 1024 ** 3)).toBe("1.5 GiB");
  });

  /** Bytes are shown whole — "512.0 B" is noise, and a sub-KiB value never needs a
   *  decimal to be actionable. */
  it("shows plain bytes without a decimal", () => {
    expect(formatBytes(512)).toBe("512 B");
  });

  it("survives zero, negatives and nonsense rather than printing NaN", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(-1)).toBe("0 B");
    expect(formatBytes(Number.NaN)).toBe("0 B");
    expect(formatBytes(Number.POSITIVE_INFINITY)).toBe("0 B");
  });

  /** A 5000-node cluster's total memory runs to petabytes; the unit table must not run
   *  off its end and index past the array. */
  it("caps at the largest unit it knows", () => {
    expect(formatBytes(1024 ** 6)).toContain("PiB");
    expect(formatBytes(1024 ** 8)).toContain("PiB");
  });
});

describe("formatCores", () => {
  /** One decimal is meaningful for a per-node figure (0.5 cores is a real request);
   *  at cluster scale it is four digits of noise, so the format switches. */
  it("keeps a decimal for small values and drops it for large ones", () => {
    expect(formatCores(1.5)).toBe("1.5");
    expect(formatCores(8)).toBe("8.0");
    expect(formatCores(99.9)).toBe("99.9");
    expect(formatCores(40000)).toBe("40,000");
  });

  it("does not print NaN", () => {
    expect(formatCores(Number.NaN)).toBe("0");
  });
});

describe("formatAge", () => {
  afterEach(() => vi.useRealTimers());

  it("steps through seconds, minutes, hours and days", () => {
    vi.useFakeTimers();
    const now = 1_800_000_000;
    vi.setSystemTime(now * 1000);

    expect(formatAge(now - 5)).toBe("5s");
    expect(formatAge(now - 90)).toBe("1m");
    expect(formatAge(now - 3 * 3600)).toBe("3h");
    expect(formatAge(now - 2 * 86400)).toBe("2d");
  });

  /** An object with no timestamp gets an em dash, not "0s" — which would claim it was
   *  created this instant. */
  it("shows a dash when there is no timestamp", () => {
    expect(formatAge(0)).toBe("—");
  });

  /** Clock skew between the control plane and the browser can put a creation stamp in
   *  the future; that must read as "just now", not a negative age. */
  it("clamps a future timestamp to zero", () => {
    vi.useFakeTimers();
    const now = 1_800_000_000;
    vi.setSystemTime(now * 1000);
    expect(formatAge(now + 600)).toBe("0s");
  });
});
