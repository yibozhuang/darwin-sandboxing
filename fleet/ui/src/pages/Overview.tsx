// SPDX-License-Identifier: MIT

/**
 * The landing page, drawn entirely from `GET /api/v1/summary`.
 *
 * One request, one bounded response — no Node or App list is fetched here. That is the
 * whole point: this page renders identically against three nodes and five thousand.
 *
 * It leads with a **verdict**, not a grid of numbers. The first question an operator has
 * is "is anything wrong", and a row of counters makes them work that out for themselves.
 * The counters are still here, below, for when the answer is "yes — what?".
 */
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { ApiError, api } from "@/api/client";
import { loadError } from "@/api/useWatchedList";
import type { Summary } from "@/api/types";
import { AnimatedNumber } from "@/components/AnimatedNumber";
import { Brand } from "@/components/Brand";
import { IconArrowRight, IconCheck, IconNodes, IconWarning } from "@/components/icons";
import {
  Button,
  Card,
  Dot,
  Empty,
  Mono,
  Pill,
  Section,
  Spinner,
  Status,
  formatAge,
  formatBytes,
  formatCores,
  toneText,
  type Tone,
} from "@/components/ui";

/** The cluster's headline state, and why. */
export function verdict(s: Summary): { tone: Tone; headline: string; detail: string } {
  if (s.nodes.total === 0) {
    return {
      tone: "muted",
      headline: "No nodes have joined",
      detail: "The control plane is running, but there is nothing to schedule onto yet.",
    };
  }
  const problems: string[] = [];
  if (s.replicas.pending > 0) {
    problems.push(
      `${s.replicas.pending} replica${s.replicas.pending === 1 ? "" : "s"} could not be placed`,
    );
  }
  const notStarting = s.replicas.scheduled - s.replicas.ready;
  if (notStarting > 0) problems.push(`${notStarting} placed but not ready`);
  if (s.nodes.not_ready > 0) {
    problems.push(`${s.nodes.not_ready} node${s.nodes.not_ready === 1 ? "" : "s"} not ready`);
  }

  if (problems.length === 0) {
    return {
      tone: "ok",
      headline: "Everything is running",
      detail: `${s.replicas.ready} of ${s.replicas.desired} replicas ready across ${s.nodes.ready} node${
        s.nodes.ready === 1 ? "" : "s"
      }.`,
    };
  }
  // Unplaced replicas mean the cluster cannot satisfy what was asked of it. The rest are
  // degradations it may still recover from on its own, so they read as warnings.
  return {
    tone: s.replicas.pending > 0 ? "bad" : "warn",
    headline:
      s.apps.degraded > 0
        ? `${s.apps.degraded} app${s.apps.degraded === 1 ? "" : "s"} degraded`
        : "Cluster degraded",
    detail: `${problems.join(" · ")}.`,
  };
}

export function Overview() {
  const query = useQuery({
    queryKey: ["summary"],
    queryFn: () => api.summary(),
    refetchInterval: 5_000,
  });
  const { data, isPending } = query;
  const error = loadError(query);
  const version = useQuery({ queryKey: ["version"], queryFn: () => api.version() });
  const queryClient = useQueryClient();
  // Invalidate EVERYTHING, not just this query: if the control plane was down, every
  // page's data is equally stale, and a retry that fixed only the panel you happen to be
  // looking at would leave the rest quietly wrong.
  const retry = () => void queryClient.invalidateQueries();

  // Error before pending, but only when there is nothing to show. A query that has never
  // succeeded stays `isPending` while it retries and after it gives up, so checking
  // pending first makes this unreachable — that is how an unreachable control plane
  // rendered a spinner forever. Once data HAS arrived, a later failure is a staleness
  // banner instead (below).
  if (error && !data) return <LoadError error={error} onRetry={retry} />;
  if (isPending || !data) return <Spinner label="Reading the cluster" />;

  const s: Summary = data;
  const v = verdict(s);
  const empty = s.nodes.total === 0 && s.apps.total === 0;

  return (
    <div className="grid gap-6">
      {error != null && (
        <Card className="border-warn/40 px-4 py-2 text-sm text-warn" role="status">
          <span className="flex flex-wrap items-center gap-3">
            Not updating — {String((error as Error).message ?? error)}
            <Button onClick={retry}>Retry</Button>
          </span>
        </Card>
      )}

      <Masthead version={version.data?.version} />

      <Hero summary={s} verdict={v} />

      {empty ? (
        <GettingStarted />
      ) : (
        <>
          <div className="grid grid-cols-[repeat(auto-fit,minmax(190px,1fr))] gap-3">
            <StatLink
              to="/nodes"
              label="Nodes ready"
              value={s.nodes.ready}
              of={s.nodes.total}
              tone={s.nodes.not_ready > 0 ? "warn" : "ok"}
              note={
                s.nodes.unschedulable > 0
                  ? `${s.nodes.unschedulable} unschedulable`
                  : "all accepting work"
              }
            />
            <StatLink
              to="/apps"
              label="Replicas ready"
              value={s.replicas.ready}
              of={s.replicas.desired}
              tone={
                s.replicas.pending > 0 ? "bad" : s.replicas.ready < s.replicas.desired ? "warn" : "ok"
              }
              note={s.replicas.pending > 0 ? `${s.replicas.pending} unplaced` : "all placed"}
            />
            <StatLink
              to="/apps"
              label="Apps"
              value={s.apps.total}
              tone={s.apps.degraded > 0 ? "warn" : "ok"}
              note={s.apps.degraded > 0 ? `${s.apps.degraded} degraded` : "all healthy"}
            />
            <StatLink
              to="/nodes"
              label="Sandboxes"
              value={s.sandboxes}
              note="running now"
            />
          </div>

          <div className="grid gap-3 md:grid-cols-2">
            {s.used ? (
              <>
                <UsageMeter
                  label="CPU in use"
                  // Summed percent-of-one-core across sandboxes, against the cluster's
                  // cores. 250% of a 42-core cluster is 2.5 cores, not 250%.
                  value={s.used.cpu_percent / 100}
                  total={s.capacity.cpu_cores}
                  format={(n) => `${formatCores(n)} cores`}
                  note={`measured on ${s.used.nodes_reporting} node${s.used.nodes_reporting === 1 ? "" : "s"} · ${formatCores(s.allocated.cpu_cores)} reserved`}
                />
                <UsageMeter
                  label="Memory in use"
                  value={s.used.memory_bytes}
                  total={s.capacity.memory_bytes}
                  format={formatBytes}
                  note={`measured on ${s.used.nodes_reporting} node${s.used.nodes_reporting === 1 ? "" : "s"} · ${formatBytes(s.allocated.memory_bytes)} reserved`}
                />
              </>
            ) : (
              <>
            <Meter
              label="CPU committed"
              used={s.allocated.cpu_cores}
              total={s.capacity.cpu_cores}
              format={(n) => `${formatCores(n)} cores`}
              // Nothing committed while replicas ARE running means the apps declare no
              // request — not that the cluster is idle. Without saying so, an empty bar
              // on a busy cluster reads as a broken gauge.
              unset={s.allocated.cpu_cores === 0 && s.replicas.scheduled > 0}
            />
            <Meter
              label="Memory committed"
              used={s.allocated.memory_bytes}
              total={s.capacity.memory_bytes}
              format={formatBytes}
              unset={s.allocated.memory_bytes === 0 && s.replicas.scheduled > 0}
            />
              </>
            )}
          </div>

          <NodeStrip nodes={s.busiest_nodes} total={s.nodes.total} />

          <div className="grid items-start gap-4 xl:grid-cols-2">
            <Section
              title={
                s.apps.degraded > s.degraded_apps.length
                  ? `Needs attention (top ${s.degraded_apps.length} of ${s.apps.degraded})`
                  : "Needs attention"
              }
            >
              {s.degraded_apps.length === 0 ? (
                <Empty icon={<IconCheck size={22} />}>
                  Every app has all of its replicas ready.
                </Empty>
              ) : (
                <table className="w-full">
                  <thead>
                    <tr>
                      <Th>App</Th>
                      <Th numeric>Ready</Th>
                      <Th numeric>Placed</Th>
                      <Th numeric>Wanted</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {s.degraded_apps.map((a) => (
                      <tr key={`${a.namespace}/${a.name}`} className="border-t border-line">
                        <Td>
                          <Link
                            to={`/apps/${a.namespace}/${a.name}`}
                            className="font-medium hover:text-accent hover:underline"
                          >
                            {a.namespace === "default" ? a.name : `${a.namespace}/${a.name}`}
                          </Link>
                          {/* Named, not left to be inferred from three numbers: these are
                              different failures with different fixes. */}
                          <div className="text-xs text-muted">
                            {a.scheduled < a.desired
                              ? "no node fits the rest"
                              : "placed, not passing health checks"}
                          </div>
                        </Td>
                        <Td numeric>
                          <Pill tone={a.ready === 0 ? "bad" : "warn"}>{a.ready}</Pill>
                        </Td>
                        <Td numeric>
                          <span className={a.scheduled < a.desired ? "text-bad" : ""}>
                            {a.scheduled}
                          </span>
                        </Td>
                        <Td numeric>{a.desired}</Td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </Section>

            <Section
              title="Recent warnings"
              actions={
                <Link
                  to="/events"
                  className="flex items-center gap-1 text-xs text-muted transition-colors hover:text-accent"
                >
                  All events <IconArrowRight size={13} />
                </Link>
              }
            >
              {s.warnings.length === 0 ? (
                <Empty icon={<IconCheck size={22} />}>Nothing has gone wrong recently.</Empty>
              ) : (
                <table className="w-full">
                  <thead>
                    <tr>
                      <Th numeric>Age</Th>
                      <Th shrink>Reason</Th>
                      <Th>What happened</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {s.warnings.slice(0, 8).map((w, i) => (
                      <tr key={`${w.timestamp}-${w.reason}-${i}`} className="border-t border-line">
                        <Td numeric>{formatAge(w.timestamp)}</Td>
                        <Td shrink>
                          <Status tone="warn">{w.reason}</Status>
                        </Td>
                        <Td>
                          {w.message}
                          <div className="text-xs text-muted">
                            <Mono>
                              {w.involved_kind}/{w.involved_name}
                            </Mono>
                          </div>
                        </Td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </Section>
          </div>
        </>
      )}
    </div>
  );
}

/**
 * What this is, above what it is currently doing.
 *
 * The page opened straight into cluster status, which assumes the reader already knows
 * what they are looking at. Anyone arriving at a URL someone sent them does not — so the
 * product says its own name, what it does, and which cluster this is, before any number.
 */
function Masthead({ version }: { version?: string | undefined }) {
  return (
    <Card className="overflow-hidden">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-4 px-6 py-5">
        <Brand size="lg" />
        <div className="min-w-64 flex-1">
          <p className="text-sm text-ink">
            An orchestrator for sandboxed processes on bare-metal macOS.
          </p>
          <p className="mt-1 text-sm text-muted">
            Apps are scheduled across your nodes as isolated sandboxes. This dashboard is a{" "}
            <strong className="font-medium text-ink">read-only</strong> view — it observes
            the cluster; the <Mono>fleet</Mono> CLI changes it.
          </p>
        </div>
        <dl className="grid gap-x-6 gap-y-1 text-sm">
          <div className="flex items-baseline gap-2">
            <dt className="text-xs text-muted">Control plane</dt>
            <dd className="font-medium">
              <Mono>{window.location.host}</Mono>
            </dd>
          </div>
          {version && (
            <div className="flex items-baseline gap-2">
              <dt className="text-xs text-muted">Version</dt>
              <dd className="tnum font-medium">{version}</dd>
            </div>
          )}
        </dl>
      </div>
    </Card>
  );
}

/**
 * The shape of the cluster — which machines are carrying it, fullest first.
 *
 * Totals answer "how much"; this answers "where", which is the question a capacity
 * number always prompts next. It comes from the rollup already on this page (bounded to
 * the busiest few, server-side), so the landing page still never lists nodes.
 */
function NodeStrip({ nodes, total }: { nodes: Summary["busiest_nodes"]; total: number }) {
  // `?? []` as well as the boundary normalizer: this component is exported and could be
  // handed a summary from somewhere else.
  if (!nodes?.length) return null;
  return (
    <Section
      icon={<IconNodes size={15} />}
      title={nodes.length < total ? `Busiest nodes (${nodes.length} of ${total})` : "Nodes"}
      actions={
        <Link
          to="/nodes"
          className="flex items-center gap-1 text-xs text-muted transition-colors hover:text-accent"
        >
          All nodes <IconArrowRight size={13} />
        </Link>
      }
    >
      <div className="grid gap-px bg-line sm:grid-cols-2 xl:grid-cols-4">
        {nodes.map((n) => {
          // The bar shows what is MEASURED when the node reports it, and what is
          // reserved otherwise — measured is the better answer to "is this machine
          // busy", and on a cluster that declares no resources it is the only answer.
          const cpu = n.used
            ? n.used.cpu_percent / 100 / Math.max(n.cpu_capacity, 1)
            : n.cpu_capacity > 0
              ? n.cpu_used / n.cpu_capacity
              : 0;
          const mem = n.memory_capacity > 0
            ? (n.used ? n.used.memory_bytes : n.memory_used) / n.memory_capacity
            : 0;
          const pct = Math.min(1, Math.max(cpu, mem)) * 100;
          const tone = !n.ready
            ? "bg-bad"
            : pct >= 90
              ? "bg-bad"
              : pct >= 75
                ? "bg-warn"
                : "bg-accent";
          return (
            <Link
              key={n.name}
              to={`/nodes/${n.name}`}
              className="group bg-surface px-4 py-3 transition-colors hover:bg-surface-2"
            >
              <div className="flex items-center gap-2">
                <Dot tone={!n.ready ? "bad" : n.unschedulable ? "warn" : "ok"} />
                <span className="truncate font-mono text-xs" title={n.name}>
                  {n.name}
                </span>
                <span className="tnum ml-auto text-xs text-muted">{pct.toFixed(0)}%</span>
              </div>
              <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-surface-3">
                <div
                  className={`h-full rounded-full transition-[width] duration-700 ease-out ${tone}`}
                  style={{ width: `${pct > 0 ? Math.max(pct, 3) : 0}%` }}
                />
              </div>
              <div className="mt-1.5 flex items-center justify-between text-xs text-muted">
                <span className="tnum">
                  {/* Measured where the node reports it, reserved where it does not —
                      labelled either way, so the two are never read as the same number. */}
                  {n.used
                    ? `${formatCores(n.used.cpu_percent / 100)} cores in use`
                    : `${formatCores(n.cpu_used)}/${formatCores(n.cpu_capacity)} reserved`}
                </span>
                <span className="tnum">
                  {n.replicas} replica{n.replicas === 1 ? "" : "s"}
                </span>
              </div>
              {/* Not ready outranks any utilization figure, so it is said in words too. */}
              {!n.ready && <div className="mt-1 text-[11px] text-bad">not ready</div>}
              {n.ready && n.unschedulable && (
                <div className="mt-1 text-[11px] text-warn">unschedulable</div>
              )}
            </Link>
          );
        })}
      </div>
    </Section>
  );
}

/**
 * The verdict band. A hero *figure* would be one number; the useful headline here is a
 * sentence, because "is anything wrong" is not answered by any single count.
 */
function Hero({
  summary,
  verdict: v,
}: {
  summary: Summary;
  verdict: { tone: Tone; headline: string; detail: string };
}) {
  // The border carries the same signal as the text, so the state is legible before a
  // word is read — but never *only* as colour: the headline says it too.
  const ring: Record<Tone, string> = {
    ok: "border-ok/25",
    warn: "border-warn/35",
    bad: "border-bad/35",
    muted: "border-line",
  };
  // A wash of the status hue behind the headline. Tinting the surface — rather than only
  // the words — is what makes the state readable before anything is read.
  const wash: Record<Tone, string> = {
    ok: "from-ok-soft/70",
    warn: "from-warn-soft/70",
    bad: "from-bad-soft/70",
    muted: "from-surface-2",
  };
  const committed =
    summary.capacity.cpu_cores > 0
      ? Math.round((summary.allocated.cpu_cores / summary.capacity.cpu_cores) * 100)
      : 0;

  return (
    <Card className={`overflow-hidden ${ring[v.tone]}`}>
      <div
        className={`flex flex-wrap items-start gap-x-8 gap-y-4 bg-gradient-to-r ${wash[v.tone]} via-transparent to-transparent px-6 py-6`}
      >
        <div className="min-w-64 flex-1">
          <div className="text-[11px] font-medium uppercase tracking-wider text-muted">
            Cluster status
          </div>
          <h1 className="mt-1.5 flex items-center gap-2.5 text-[2.15rem] font-semibold leading-tight tracking-tight">
            <span className={`${toneText[v.tone]} shrink-0`}>
              {v.tone === "ok" ? <IconCheck size={26} /> : <IconWarning size={26} />}
            </span>
            <span className={toneText[v.tone]}>{v.headline}</span>
          </h1>
          <p className="mt-1.5 text-sm text-muted">{v.detail}</p>
        </div>
        <dl className="grid grid-cols-2 gap-x-8 gap-y-2 text-sm sm:grid-cols-3">
          <Fact label="Nodes" value={`${summary.nodes.ready}/${summary.nodes.total}`} />
          <Fact label="Apps" value={summary.apps.total} />
          <Fact
            label="Sandboxes"
            value={<AnimatedNumber value={summary.sandboxes} format={(n) => Math.round(n).toLocaleString()} />}
          />
          <Fact label="CPU committed" value={`${committed}%`} />
          <Fact label="Namespaces" value={summary.counts["namespaces"] ?? 1} />
        </dl>
      </div>
    </Card>
  );
}

function Fact({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div>
      <dt className="text-[11px] uppercase tracking-wide text-muted">{label}</dt>
      <dd className="tnum font-medium">{value}</dd>
    </div>
  );
}

/**
 * What a cluster with nothing in it shows — which is also the first thing anyone opening
 * this dashboard sees. A grid of zeroes explains nothing; this says what the thing in
 * front of them is, and what to do next.
 */
function GettingStarted() {
  return (
    <div className="grid gap-4">
      <div className="grid gap-3 md:grid-cols-3">
        <Step
          n={1}
          title="Join a node"
          to="/nodes"
          cta="Nodes"
          body={
            <>
              Run <Mono>fleet agent --server &lt;url&gt;</Mono> on a machine. It registers
              itself and starts reporting its capacity.
            </>
          }
        />
        <Step
          n={2}
          title="Deploy an app"
          to="/apps"
          cta="Apps"
          body={
            <>
              <Mono>fleet apply -f app.yaml</Mono> with an image and a replica count. The
              scheduler places it across the cluster.
            </>
          }
        />
        <Step
          n={3}
          title="Watch it run"
          to="/events"
          cta="Events"
          body={
            <>
              Every page here streams live. Events explain what the control plane decided,
              and why.
            </>
          }
        />
      </div>
    </div>
  );
}

function Step({
  n,
  title,
  body,
  to,
  cta,
}: {
  n: number;
  title: string;
  body: React.ReactNode;
  to: string;
  cta: string;
}) {
  return (
    <Card interactive className="flex flex-col gap-2 p-4">
      <div className="flex items-center gap-2">
        <span className="grid size-6 place-items-center rounded-full bg-surface-2 text-xs font-semibold text-accent">
          {n}
        </span>
        <h3 className="font-medium">{title}</h3>
      </div>
      <p className="flex-1 text-sm text-muted">{body}</p>
      <Link
        to={to}
        className="flex items-center gap-1 text-sm font-medium text-accent hover:underline"
      >
        {cta} <IconArrowRight size={14} />
      </Link>
    </Card>
  );
}

/** A headline number that is also a way in — the whole tile is the hit target. */
function StatLink({
  to,
  label,
  value,
  of,
  note,
  tone,
}: {
  to: string;
  label: string;
  value: number;
  of?: number;
  note?: string;
  tone?: Tone;
}) {
  const text: Record<Tone, string> = {
    ok: "text-ok",
    warn: "text-warn",
    bad: "text-bad",
    muted: "text-muted",
  };
  return (
    <Link to={to} className="card card-interactive group relative overflow-hidden px-4 py-3.5">
      <div className="flex items-baseline gap-1">
        <span className={`figure text-[2.1rem] font-semibold leading-none ${tone ? text[tone] : ""}`}>
          <AnimatedNumber value={value} format={(n) => Math.round(n).toLocaleString()} />
        </span>
        {of != null && <span className="tnum text-lg leading-none text-muted">/{of}</span>}
      </div>
      <div className="mt-2 text-[11px] font-medium uppercase tracking-wider text-muted">
        {label}
      </div>
      {note && <div className="mt-0.5 text-xs text-muted">{note}</div>}
      {/* Fills in on hover: the tile is a link, and a card with no affordance does not
          say so. */}
      <span className="absolute inset-x-0 bottom-0 h-0.5 origin-left scale-x-0 bg-accent transition-transform duration-200 group-hover:scale-x-100" />
    </Link>
  );
}

/**
 * What is actually being used, against what the machines have.
 *
 * Preferred over the committed meter whenever the nodes report it, because it answers
 * the question people actually ask of a dashboard — is this cluster busy — which
 * reservations cannot answer at all on a cluster whose Apps declare no `resources`. The
 * reserved figure is kept in the sub-line, since the scheduler still places on it.
 */
function UsageMeter({
  label,
  value,
  total,
  format,
  note,
}: {
  label: string;
  value: number;
  total: number;
  format: (n: number) => string;
  note: string;
}) {
  const pct = total > 0 ? Math.min(100, (value / total) * 100) : 0;
  const tone =
    pct >= 90 ? "from-bad/70 to-bad" : pct >= 75 ? "from-warn/70 to-warn" : "from-ok/60 to-ok";
  return (
    <Card className="px-4 py-3.5">
      <div className="flex items-baseline justify-between gap-3">
        <span className="text-xs uppercase tracking-wide text-muted">{label}</span>
        <span className="tnum text-sm">
          {format(value)} <span className="text-muted">of {format(total)}</span>
        </span>
      </div>
      <div
        className="mt-2.5 h-2.5 overflow-hidden rounded-full bg-surface-3"
        role="meter"
        aria-valuenow={Math.round(pct)}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label={label}
      >
        <div
          className={`h-full rounded-full bg-gradient-to-r transition-[width] duration-700 ease-out ${tone}`}
          style={{ width: `${pct > 0 ? Math.max(pct, 2) : 0}%` }}
        />
      </div>
      <div className="mt-1.5 text-xs text-muted">
        <span className="tnum">{pct.toFixed(0)}% in use</span> · {note}
      </div>
    </Card>
  );
}

/**
 * Committed vs. capacity. Shows the ratio as a bar *and* as text — a bar alone can't be
 * read precisely, and these are numbers an operator acts on. One hue, more-is-more: this
 * is magnitude against a limit, not identity.
 */
function Meter({
  label,
  used,
  total,
  format,
  unset,
}: {
  label: string;
  used: number;
  total: number;
  format: (n: number) => string;
  /** Work is running, but no App declared a request for this resource. */
  unset?: boolean;
}) {
  const pct = total > 0 ? Math.min(100, (used / total) * 100) : 0;
  const tone =
    pct >= 90
      ? "from-bad/70 to-bad"
      : pct >= 75
        ? "from-warn/70 to-warn"
        : "from-accent/60 to-accent";
  return (
    <Card className="px-4 py-3.5">
      <div className="flex items-baseline justify-between gap-3">
        <span className="text-xs uppercase tracking-wide text-muted">{label}</span>
        <span className="tnum text-sm">
          {format(used)} <span className="text-muted">of {format(total)}</span>
        </span>
      </div>
      <div
        className="mt-2 h-2.5 overflow-hidden rounded-full bg-surface-2"
        role="meter"
        aria-valuenow={Math.round(pct)}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label={label}
      >
        {/* A floor of 2%, so a small-but-nonzero value still reads as a mark rather than
            disappearing into the track. */}
        <div
          className={`h-full rounded-full bg-gradient-to-r transition-[width] duration-700 ease-out ${tone}`}
          style={{ width: `${pct > 0 ? Math.max(pct, 2) : 0}%` }}
        />
      </div>
      <div className="mt-1.5 text-xs text-muted">
        {unset ? (
          <>
            Nothing reserved — no app declares <Mono>resources</Mono>, so the scheduler
            places without reserving. {format(total)} advertised.
          </>
        ) : (
          <span className="tnum">
            {pct.toFixed(0)}% committed · {format(Math.max(0, total - used))} free
          </span>
        )}
      </div>
    </Card>
  );
}

/**
 * Why the page is empty. The cases differ completely: an unreachable control plane is an
 * operator's problem to fix, while a 403 here is by design (the rollup is cluster-wide
 * data a namespace-scoped token may not read).
 */
function LoadError({ error, onRetry }: { error: unknown; onRetry: () => void }) {
  const apiError = error instanceof ApiError ? error : undefined;
  return (
    <Card className="p-4 text-sm text-bad" role="alert">
      {(error as Error).message}
      {apiError?.isForbidden && (
        <p className="mt-2 text-muted">
          The rollup is cluster-wide data, so a namespace-scoped token is refused here. The{" "}
          <Link to="/apps" className="underline">
            Apps
          </Link>{" "}
          page works with one.
        </p>
      )}
      {apiError?.isMissingEndpoint && (
        <p className="mt-2 text-muted">
          This control plane has no <Mono>/api/v1/summary</Mono>, which means it is older
          than this dashboard — that endpoint shipped alongside it. Upgrade the control
          plane, or point this page at one built from the same source. The other pages still
          work; Nodes will show <Mono>—</Mono> for committed capacity, which the older API
          does not report.
        </p>
      )}
      {apiError?.isUnreachable && (
        <p className="mt-2 text-muted">
          Nothing answered. Start a control plane (<Mono>fleet server</Mono>), or — if this is{" "}
          <Mono>npm run dev</Mono> — point its proxy at one with{" "}
          <Mono>FLEET_SERVER=&lt;url&gt;</Mono>.
        </p>
      )}
      {/* Explicit, because polling stops once a query settles into an error: without a way
          to ask again, a control plane that came back would go unnoticed until reload. */}
      <div className="mt-3">
        <Button onClick={onRetry}>Retry</Button>
      </div>
    </Card>
  );
}

/**
 * `numeric` shrinks a column to its content and right-aligns it; `shrink` hugs without
 * re-aligning. Without them a four-column table spreads evenly across the full width,
 * stranding a one-digit count in the middle of empty space.
 */
function Th({
  children,
  numeric,
  shrink,
}: {
  children: React.ReactNode;
  numeric?: boolean;
  shrink?: boolean;
}) {
  return (
    <th
      className={`px-4 py-2 text-[11px] font-medium uppercase tracking-wide text-muted ${
        numeric || shrink ? "w-px whitespace-nowrap" : ""
      } ${numeric ? "text-right" : "text-left"}`}
    >
      {children}
    </th>
  );
}

function Td({
  children,
  numeric,
  shrink,
}: {
  children: React.ReactNode;
  numeric?: boolean;
  shrink?: boolean;
}) {
  return (
    <td
      className={`px-4 py-2 align-top text-sm ${numeric || shrink ? "w-px whitespace-nowrap" : ""} ${
        numeric ? "tnum text-right" : ""
      }`}
    >
      {children}
    </td>
  );
}
