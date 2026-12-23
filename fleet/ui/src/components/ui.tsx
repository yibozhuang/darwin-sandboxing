// SPDX-License-Identifier: MIT

/**
 * The shared primitives. Small on purpose: a handful of components used everywhere
 * beats a component library, and keeps the bundle in the range where the whole
 * dashboard ships inside the control-plane binary.
 */
import { useSyncExternalStore, type ReactNode } from "react";

export type Tone = "ok" | "warn" | "bad" | "muted";

export const toneText: Record<Tone, string> = {
  ok: "text-ok",
  warn: "text-warn",
  bad: "text-bad",
  muted: "text-muted",
};

const toneBg: Record<Tone, string> = {
  ok: "bg-ok",
  warn: "bg-warn",
  bad: "bg-bad",
  muted: "bg-muted",
};

/** Tinted fill + matching ink. A pill on a soft wash of its own hue reads as a state at
 *  a glance, where coloured text on the card surface reads as just another word. */
export const toneSoft: Record<Tone, string> = {
  ok: "bg-ok-soft text-ok",
  warn: "bg-warn-soft text-warn",
  bad: "bg-bad-soft text-bad",
  muted: "bg-surface-2 text-muted",
};

export function Card({
  children,
  className = "",
  role,
  interactive,
}: {
  children: ReactNode;
  className?: string;
  // Some cards ARE an alert or a status region; the role has to reach the element that
  // a screen reader announces, not a wrapper inside it.
  role?: string;
  /** Lift on hover. Only for cards that actually do something when clicked. */
  interactive?: boolean;
}) {
  return (
    <div role={role} className={`card ${interactive ? "card-interactive" : ""} ${className}`}>
      {children}
    </div>
  );
}

export function Section({
  title,
  actions,
  icon,
  children,
}: {
  title: ReactNode;
  actions?: ReactNode;
  icon?: ReactNode;
  children: ReactNode;
}) {
  return (
    <Card className="overflow-x-auto">
      <div className="flex items-center gap-2 border-b border-line bg-surface-2/40 px-4 py-2.5">
        {icon && <span className="text-muted">{icon}</span>}
        <h2 className="text-sm font-semibold text-ink">{title}</h2>
        {actions && <div className="ml-auto">{actions}</div>}
      </div>
      {children}
    </Card>
  );
}

/** A headline number. `sub` carries the unit or the denominator, never a second number
 *  competing for attention with the first. */
export function Stat({
  label,
  value,
  sub,
  tone,
}: {
  label: string;
  value: ReactNode;
  // Explicitly `| undefined`: under `exactOptionalPropertyTypes` an optional prop
  // cannot be passed an undefined value, and every caller here computes these
  // conditionally.
  sub?: ReactNode | undefined;
  tone?: Tone | undefined;
}) {
  return (
    <Card className="px-4 py-3">
      <div className={`tnum text-2xl font-semibold ${tone ? toneText[tone] : ""}`}>{value}</div>
      <div className="mt-0.5 text-xs text-muted">{label}</div>
      {sub && <div className="mt-1 text-xs text-muted">{sub}</div>}
    </Card>
  );
}

export function Dot({ tone, pulse }: { tone: Tone; pulse?: boolean }) {
  return (
    <span
      className={`inline-block size-2 shrink-0 rounded-full align-middle ${toneBg[tone]} ${
        pulse ? "pulse" : ""
      }`}
      aria-hidden="true"
    />
  );
}

/** Status as a word plus a dot. The word carries the meaning — colour alone fails for
 *  the ~4% of users who can't distinguish the greens from the reds. */
export function Status({ tone, children }: { tone: Tone; children: ReactNode }) {
  return (
    <span className={`inline-flex items-center gap-1.5 ${toneText[tone]}`}>
      <Dot tone={tone} />
      {children}
    </span>
  );
}

export function Pill({ tone, children }: { tone: Tone; children: ReactNode }) {
  return (
    <span
      className={`tnum inline-block rounded-full px-2 py-0.5 text-xs font-semibold ${toneSoft[tone]}`}
    >
      {children}
    </span>
  );
}

export function Mono({ children }: { children: ReactNode }) {
  return <span className="font-mono text-xs">{children}</span>;
}

/** An empty state with something to look at. The icon is decoration — the sentence is
 *  what explains why the panel is empty, and it is never omitted. */
export function Empty({ children, icon }: { children: ReactNode; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-2.5 px-6 py-10 text-center">
      {icon && (
        <span className="grid size-11 place-items-center rounded-2xl bg-surface-2 text-muted">
          {icon}
        </span>
      )}
      <p className="max-w-md text-sm text-muted">{children}</p>
    </div>
  );
}

/**
 * Loading rows shaped like the content that replaces them.
 *
 * A skeleton holds the layout still, so the page does not jump when data lands — and it
 * says "a table is coming" where a spinner says only "something is happening".
 */
export function Skeleton({ rows = 5 }: { rows?: number }) {
  return (
    <div className="divide-y divide-line" aria-hidden="true">
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="flex items-center gap-4 px-4 py-3">
          <span
            className="h-3.5 animate-pulse rounded bg-surface-2"
            // Varied widths, so it reads as text rather than a progress bar.
            style={{ width: `${28 + ((i * 37) % 34)}%`, animationDelay: `${i * 80}ms` }}
          />
          <span
            className="ml-auto h-3.5 w-16 animate-pulse rounded bg-surface-2"
            style={{ animationDelay: `${i * 80 + 40}ms` }}
          />
        </div>
      ))}
    </div>
  );
}

export function Spinner({ label = "Loading" }: { label?: string }) {
  return (
    <div className="flex items-center gap-2.5 px-4 py-6 text-sm text-muted" role="status">
      <span className="size-3.5 animate-spin rounded-full border-2 border-line border-t-accent" />
      {label}…
    </div>
  );
}

export function Button({
  children,
  onClick,
  type = "button",
  variant = "default",
  disabled,
  title,
}: {
  children: ReactNode;
  onClick?: () => void;
  type?: "button" | "submit";
  variant?: "default" | "primary" | "danger";
  disabled?: boolean | undefined;
  title?: string | undefined;
}) {
  const variants = {
    default: "border-line bg-surface hover:border-line-strong hover:bg-surface-2",
    primary: "border-transparent bg-accent text-white hover:brightness-110",
    danger: "border-line text-bad hover:bg-bad-soft",
  };
  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled}
      title={title}
      className={`rounded-lg border px-3 py-1.5 text-sm font-medium shadow-[var(--shadow-1)] transition-all active:translate-y-px disabled:cursor-not-allowed disabled:opacity-40 ${variants[variant]}`}
    >
      {children}
    </button>
  );
}

/** Bytes in the units an operator reads capacity in. */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  const i = Math.min(units.length - 1, Math.floor(Math.log2(bytes) / 10));
  const n = bytes / 1024 ** i;
  return `${n < 10 && i > 0 ? n.toFixed(1) : Math.round(n * 10) / 10} ${units[i]}`;
}

export function formatPercent(pct: number): string {
  return pct > 0 && pct < 1 ? "<1%" : `${pct.toFixed(0)}%`;
}

export function formatCores(cores: number): string {
  if (!Number.isFinite(cores)) return "0";
  // A measured sliver of a core would round to "0.0", which reads as "doing nothing"
  // beside a memory figure that plainly says otherwise. Say it is small instead.
  if (cores > 0 && cores < 0.1) return cores < 0.001 ? "<0.001" : cores.toFixed(3);
  return cores >= 100 ? Math.round(cores).toLocaleString() : cores.toFixed(1);
}

function subscribeClock(tick: () => void) {
  const timer = setInterval(tick, 1000);
  return () => clearInterval(timer);
}

export function Age({ since }: { since: number }) {
  return useSyncExternalStore(subscribeClock, () => formatAge(since));
}

/** Compact age from unix seconds, matching what `fleet get` prints. */
export function formatAge(unixSeconds: number): string {
  if (!unixSeconds) return "—";
  const d = Math.max(0, Math.floor(Date.now() / 1000 - unixSeconds));
  if (d < 60) return `${d}s`;
  if (d < 3600) return `${Math.floor(d / 60)}m`;
  if (d < 86400) return `${Math.floor(d / 3600)}h`;
  return `${Math.floor(d / 86400)}d`;
}
