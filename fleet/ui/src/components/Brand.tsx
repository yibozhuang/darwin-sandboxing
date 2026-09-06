// SPDX-License-Identifier: MIT

/**
 * The fleet mark and wordmark.
 *
 * The mark is a formation of nodes: a filled leader with three followers, which is
 * what the product is — one control plane and the machines it schedules onto. Drawn in
 * `currentColor` so it inherits the accent and needs no light/dark variant, and as
 * geometry rather than an image so it stays crisp at any size and adds nothing to the
 * bundle beyond the markup.
 */
export function Mark({ size = 28 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      role="img"
      aria-label="fleet"
      className="shrink-0"
    >
      <defs>
        <linearGradient id="fleet-mark" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="currentColor" />
          <stop offset="100%" stopColor="currentColor" stopOpacity="0.55" />
        </linearGradient>
      </defs>
      {/* The control plane — filled, and set apart by position. */}
      <rect x="12.5" y="2" width="7" height="7" rx="2.2" fill="url(#fleet-mark)" />
      {/* Its nodes. Outlined at the same stroke weight so the group reads as one shape
          rather than four competing ones. */}
      <rect x="2" y="12.5" width="7" height="7" rx="2.2" stroke="currentColor" strokeWidth="2" />
      <rect x="12.5" y="12.5" width="7" height="7" rx="2.2" stroke="currentColor" strokeWidth="2" />
      <rect x="23" y="12.5" width="7" height="7" rx="2.2" stroke="currentColor" strokeWidth="2" />
      <rect x="12.5" y="23" width="7" height="7" rx="2.2" stroke="currentColor" strokeWidth="2" />
      {/* Links, at 60% opacity so they support the shape without competing with it. */}
      <g stroke="currentColor" strokeWidth="1.6" opacity="0.6" strokeLinecap="round">
        <path d="M16 9v3.5" />
        <path d="M12.5 16H9" />
        <path d="M23 16h-3.5" />
        <path d="M16 19.5V23" />
      </g>
    </svg>
  );
}

/** Mark + wordmark. `size` drives both, so the lockup scales as one thing. */
export function Brand({ size = "md" }: { size?: "md" | "lg" }) {
  const lg = size === "lg";
  return (
    <div className="flex items-center gap-2.5 text-accent">
      <Mark size={lg ? 40 : 30} />
      <span
        className={`brand-text font-semibold tracking-tight ${lg ? "text-4xl" : "text-2xl"}`}
        // Slightly tightened: at display sizes the default tracking on a short
        // lowercase word reads as loose.
        style={{ letterSpacing: "-0.025em" }}
      >
        fleet
      </span>
    </div>
  );
}
