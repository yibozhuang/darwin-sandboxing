// SPDX-License-Identifier: MIT

/**
 * The application shell.
 *
 * The nav has two halves. The top is fixed — the pages worth hand-building, in the order
 * an operator reaches for them. The bottom is **generated from `/api/v1/kinds`**, so a
 * custom kind registered at runtime appears here without a UI change; that is the whole
 * point of the generic resource pages behind it.
 *
 * Counts come from the cluster rollup, so the sidebar never lists an object to render a
 * badge.
 */
import { useState } from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, ApiError } from "@/api/client";
import type { Summary } from "@/api/types";
import { getToken, roleOf } from "@/auth/session";
import { useKinds } from "@/pages/Resource";
import { Brand } from "./Brand";
import {
  IconApps,
  IconEvents,
  IconReplicas,
  IconNetworking,
  IconNodes,
  IconOverview,
  IconResource,
} from "./icons";
import { Button, Dot } from "./ui";

interface NavItem {
  to: string;
  label: string;
  /** Key into the rollup's `counts` map (a kind's plural). */
  countKey?: string;
  /**
   * For entries that are not a kind. Replicas are derived from App placements — there is
   * no Replica object to count — so its badge reads the scheduled total instead.
   */
  count?: (s: Summary) => number;
  end?: boolean;
  icon: React.ComponentType<{ size?: number }>;
}

const PRIMARY: NavItem[] = [
  { to: "/", label: "Overview", end: true, icon: IconOverview },
  { to: "/apps", label: "Apps", countKey: "apps", icon: IconApps },
  { to: "/replicas", label: "Replicas", icon: IconReplicas, count: (s) => s.replicas.scheduled },
  { to: "/nodes", label: "Nodes", countKey: "nodes", icon: IconNodes },
  { to: "/networking", label: "Networking", countKey: "services", icon: IconNetworking },
  { to: "/events", label: "Events", countKey: "events", icon: IconEvents },
];

/** Kinds the hand-built pages above already cover, so they aren't listed twice. */
const COVERED = new Set([
  "apps",
  "nodes",
  "events",
  // The Networking page covers all three of these together, because they are one story
  // read top to bottom: an Ingress opens a port that forwards to a Service, whose
  // endpoints are wherever that App's ready replicas are, and a NetworkPolicy says who
  // may reach them. Split across three nav entries they read as unrelated lists.
  "services",
  "ingresses",
  "networkpolicies",
]);

export function Layout({ onSignOut, sessionRole }: { onSignOut: () => void; sessionRole?: string }) {
  const [open, setOpen] = useState(false);
  const summary = useQuery({
    queryKey: ["summary"],
    queryFn: () => api.summary(),
    refetchInterval: 5_000,
    // A namespace-scoped token is refused the cluster rollup by design. That is not an
    // error worth retrying every five seconds — the badges simply go missing.
    retry: false,
  });
  const version = useQuery({ queryKey: ["version"], queryFn: () => api.version() });
  const kinds = useKinds();

  const location = useLocation();
  const counts = summary.data?.counts;
  const badge = (item: NavItem): number | undefined => {
    if (item.count) return summary.data ? item.count(summary.data) : undefined;
    return item.countKey ? counts?.[item.countKey] : undefined;
  };
  const token = getToken();
  const role = sessionRole ?? (token ? roleOf(token) : null);
  const restricted = summary.error instanceof ApiError && summary.error.isForbidden;
  // `Array.isArray` rather than `?? []`: this is the nav for the WHOLE app, so a
  // `/api/v1/kinds` response that isn't the expected array — an intercepting proxy, a
  // future server change — would otherwise throw here and white-screen every page
  // instead of just dropping the generated links.
  const others = (Array.isArray(kinds.data) ? kinds.data : [])
    .filter((k) => !COVERED.has(k.plural))
    .sort((a, b) => a.kind.localeCompare(b.kind));

  // The active item gets an accent rail as well as a fill: on a dark surface a tinted
  // background alone is a subtle difference, and "which page am I on" should not be.
  const linkClass = ({ isActive }: { isActive: boolean }) =>
    `group relative flex items-center gap-2.5 rounded-lg py-2 pl-3 pr-2.5 text-sm transition-all ${
      isActive
        ? "bg-accent-soft font-medium text-ink before:absolute before:inset-y-1.5 before:left-0 before:w-[3px] before:rounded-full before:bg-accent"
        : "text-muted hover:bg-surface-2 hover:text-ink"
    }`;

  return (
    <div className="flex min-h-screen flex-col md:flex-row">
      <button className="border-b border-line p-3 text-left md:hidden" aria-expanded={open} onClick={() => setOpen(!open)}>
        Fleet · {open ? "Close menu" : "Menu"}
      </button>
      <nav
        className={`${open ? "flex" : "hidden"} shrink-0 flex-col overflow-y-auto border-r border-line bg-surface/80 backdrop-blur md:flex md:w-56`}
        onClick={(e) => { if ((e.target as Element).closest("a")) setOpen(false); }}
      >
        <Link
          to="/"
          className="block px-4 pb-3 pt-5 transition-opacity hover:opacity-80"
          aria-label="fleet — overview"
        >
          <Brand />
          <div className="mt-1 text-xs text-muted">sandbox orchestrator</div>
        </Link>

        <ul className="px-2">
          {PRIMARY.map((item) => (
            <li key={item.to}>
              <NavLink to={item.to} end={item.end ?? false} className={linkClass}>
                {({ isActive }) => (
                  <>
                    <span className={isActive ? "text-accent" : "text-muted group-hover:text-ink"}>
                      <item.icon size={17} />
                    </span>
                    {item.label}
                    {badge(item) != null && (
                      <span className="tnum ml-auto rounded-md bg-surface-2 px-1.5 py-0.5 text-xs text-muted">
                        {badge(item)}
                      </span>
                    )}
                  </>
                )}
              </NavLink>
            </li>
          ))}
        </ul>

        {others.length > 0 && (
          <>
            <div className="px-5 pb-1 pt-5 text-xs font-semibold text-muted">Resources</div>
            <ul className="px-2 pb-2">
              {others.map((k) => (
                <li key={k.plural}>
                  <NavLink to={`/r/${k.plural}`} className={linkClass}>
                    {({ isActive }) => (
                      <>
                        <span
                          className={isActive ? "text-accent" : "text-muted group-hover:text-ink"}
                        >
                          <IconResource size={17} />
                        </span>
                        {k.kind}
                        {counts?.[k.plural] != null && (
                          <span className="tnum ml-auto rounded-md bg-surface-2 px-1.5 py-0.5 text-xs text-muted">
                            {counts[k.plural]}
                          </span>
                        )}
                      </>
                    )}
                  </NavLink>
                </li>
              ))}
            </ul>
          </>
        )}

        <div className="mt-auto border-t border-line px-4 py-3 text-xs text-muted">
          {/* Whether the control plane is answering at all, at the bottom of every page.
              The rollup polls on a timer, so a failing query is the honest signal. */}
          <div className="mb-2 flex items-center gap-2">
            <Dot tone={restricted ? "muted" : summary.isError ? "bad" : summary.data ? "ok" : "muted"} pulse={!summary.isError && !!summary.data} />
            <span>{restricted ? "summary access denied" : summary.isError ? "control plane unreachable" : summary.data ? "connected" : "connecting…"}</span>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span>{role ?? "no auth"}</span>
            {role && (
              <Button onClick={onSignOut}>
                Sign out
              </Button>
            )}
          </div>
          {version.data && <div className="mt-2 font-mono">v{version.data.version}</div>}
        </div>
      </nav>

      {/* Capped, not full-bleed: these are reading layouts (tables of names and counts),
          and a line of text stretched across an ultrawide display is unreadable. */}
      <main className="min-w-0 flex-1 p-3 sm:p-6">
        <div key={location.pathname} className="rise mx-auto max-w-6xl">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
