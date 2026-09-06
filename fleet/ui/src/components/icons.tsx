// SPDX-License-Identifier: MIT

/**
 * The icon set. Hand-drawn geometry rather than an icon package: eight glyphs is not
 * worth a dependency, and inline SVG inherits `currentColor` so it themes for free and
 * costs nothing at runtime.
 *
 * All are 24×24, 1.75 stroke, round caps — one visual weight, so a row of them reads as
 * a set rather than a collection. They are **secondary** to their labels everywhere they
 * appear: an icon aids scanning, it never carries the meaning alone.
 */
type IconProps = { size?: number; className?: string };

function Svg({ size = 18, className = "", children }: IconProps & { children: React.ReactNode }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={`shrink-0 ${className}`}
    >
      {children}
    </svg>
  );
}

/** Overview — a dashboard's panes. */
export function IconOverview(p: IconProps) {
  return (
    <Svg {...p}>
      <rect x="3" y="3" width="7.5" height="8.5" rx="2" />
      <rect x="13.5" y="3" width="7.5" height="5.5" rx="2" />
      <rect x="3" y="14.5" width="7.5" height="6.5" rx="2" />
      <rect x="13.5" y="11.5" width="7.5" height="9.5" rx="2" />
    </Svg>
  );
}

/** Apps — a shipped unit. */
export function IconApps(p: IconProps) {
  return (
    <Svg {...p}>
      <path d="M12 2.8 20.5 7v10L12 21.2 3.5 17V7z" />
      <path d="M3.7 7.2 12 11.6l8.3-4.4M12 11.6V21" />
    </Svg>
  );
}

/** Replicas — the same unit as an App, instanced. */
export function IconReplicas(p: IconProps) {
  return (
    <Svg {...p}>
      <rect x="3" y="3" width="8" height="8" rx="2.2" />
      <rect x="13" y="3" width="8" height="8" rx="2.2" />
      <rect x="3" y="13" width="8" height="8" rx="2.2" />
      <rect x="13" y="13" width="8" height="8" rx="2.2" />
    </Svg>
  );
}

/** Nodes — machines in a rack. */
export function IconNodes(p: IconProps) {
  return (
    <Svg {...p}>
      <rect x="3" y="4" width="18" height="6" rx="2" />
      <rect x="3" y="14" width="18" height="6" rx="2" />
      <path d="M7 7h.01M7 17h.01" />
    </Svg>
  );
}

/** Networking — a hub and what it reaches. */
export function IconNetworking(p: IconProps) {
  return (
    <Svg {...p}>
      <circle cx="12" cy="12" r="3" />
      <circle cx="12" cy="3.6" r="1.9" />
      <circle cx="4.4" cy="18" r="1.9" />
      <circle cx="19.6" cy="18" r="1.9" />
      <path d="M12 5.5v3.5M9.6 13.9 6.1 16.6M14.4 13.9l3.5 2.7" />
    </Svg>
  );
}

/** Events — a trace of what happened. */
export function IconEvents(p: IconProps) {
  return (
    <Svg {...p}>
      <path d="M3 12h4l2.5-6.5 4 13L16.5 12H21" />
    </Svg>
  );
}

/** Any other kind — a generic record. */
export function IconResource(p: IconProps) {
  return (
    <Svg {...p}>
      <path d="M5 4.5h9.5L19 9v10.5a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1v-14a1 1 0 0 1 1-1z" />
      <path d="M14 4.5V9h5" />
    </Svg>
  );
}

/** Warning — always beside a word, never alone. */
export function IconWarning(p: IconProps) {
  return (
    <Svg {...p}>
      <path d="M12 4.5 21 19.5H3z" />
      <path d="M12 10v3.5M12 16.6h.01" />
    </Svg>
  );
}

export function IconCheck(p: IconProps) {
  return (
    <Svg {...p}>
      <path d="M4.5 12.5 9.5 17.5 19.5 6.5" />
    </Svg>
  );
}

export function IconArrowRight(p: IconProps) {
  return (
    <Svg {...p}>
      <path d="M5 12h13M12.5 6l6 6-6 6" />
    </Svg>
  );
}
