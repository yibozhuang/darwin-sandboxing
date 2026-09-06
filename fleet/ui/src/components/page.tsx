// SPDX-License-Identifier: MIT

/**
 * Page furniture shared by every list and detail view.
 */
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import type { StreamState } from "@/api/useWatchedList";
import { Card, Dot, Mono, type Tone } from "./ui";

export function PageHeader({
  title,
  subtitle,
  actions,
  icon,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  /** Echoes the nav glyph, so a page confirms where you are without re-reading the nav. */
  icon?: ReactNode;
}) {
  return (
    <header className="flex flex-wrap items-end gap-3">
      <div className="flex min-w-0 items-center gap-3">
        {icon && (
          <span className="grid size-10 shrink-0 place-items-center rounded-xl bg-accent-soft text-accent">
            {icon}
          </span>
        )}
        <div className="min-w-0">
          <h1 className="truncate text-xl font-semibold tracking-tight">{title}</h1>
          {subtitle && <p className="text-sm text-muted">{subtitle}</p>}
        </div>
      </div>
      {actions && <div className="ml-auto flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}

/** Whether the watch stream is up. An operator staring at a table needs to know the
 *  difference between "nothing is changing" and "we stopped being told". */
export function StreamBadge({ state }: { state: StreamState }) {
  const map: Record<StreamState, { tone: Tone; label: string; title: string }> = {
    connecting: { tone: "muted", label: "connecting", title: "Opening the change stream" },
    live: { tone: "ok", label: "live", title: "Streaming changes as they happen" },
    polling: {
      tone: "ok",
      label: "polling",
      title:
        "The change stream did not open — some proxies buffer it — so this page is refreshing on a timer instead. The data is current either way.",
    },
    reconnecting: {
      tone: "bad",
      label: "reconnecting",
      title: "The change stream dropped; refreshing on a timer until it is back",
    },
  };
  const { tone, label, title } = map[state];
  return (
    <span className="flex items-center gap-1.5 text-xs text-muted" role="status" title={title}>
      {/* Pulses only when something really is arriving continuously. */}
      <Dot tone={tone} pulse={state === "live"} />
      {label}
    </span>
  );
}

export function FilterInput({
  value,
  onChange,
  placeholder = "Filter…",
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
}) {
  return (
    <input
      type="search"
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder={placeholder}
      aria-label={placeholder}
      className="w-48 rounded-lg border border-line bg-surface px-3 py-1.5 text-sm outline-none focus:border-accent"
    />
  );
}

/** A definition list. `mono` for machine values (images, addresses, IDs). */
export function KeyValues({
  items,
}: {
  items: [label: string, value: ReactNode, mono?: boolean][];
}) {
  return (
    <dl className="grid gap-x-6 gap-y-2 px-4 py-3 sm:grid-cols-[max-content_1fr]">
      {items.map(([label, value, mono]) => (
        <div key={label} className="contents">
          <dt className="text-xs uppercase tracking-wide text-muted">{label}</dt>
          <dd className="min-w-0 break-words text-sm">{mono ? <Mono>{value}</Mono> : value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Breadcrumb({ to, label }: { to: string; label: string }) {
  return (
    <Link to={to} className="text-sm text-muted hover:text-accent hover:underline">
      ← {label}
    </Link>
  );
}

/** An error from a request, shown in place rather than thrown away. */
export function ErrorNote({ error }: { error: unknown }) {
  if (!error) return null;
  return (
    <Card className="border-bad/40 p-3 text-sm text-bad" role="alert">
      {(error as Error).message ?? String(error)}
    </Card>
  );
}

/** Preformatted machine output — logs, YAML, JSON. Scrolls on its own axis so it can
 *  never widen the page. */
export function CodeBlock({ children, maxHeight = 480 }: { children: string; maxHeight?: number }) {
  return (
    <pre
      className="overflow-auto bg-surface-2 px-4 py-3 font-mono text-xs leading-relaxed"
      style={{ maxHeight }}
    >
      {children}
    </pre>
  );
}
