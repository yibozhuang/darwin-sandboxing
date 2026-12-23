// SPDX-License-Identifier: MIT

/**
 * One Node: its capacity, what the scheduler has committed to it, and what is running
 * on it. Cordon and drain are `fleet cordon`/`fleet drain` — the dashboard reads.
 *
 * "What is running on it" has to be derived. There is no per-sandbox object and a Node
 * doesn't record its replicas — an App's placement map does. So this page inverts every
 * App's placement to find the ones pointing here, which is cheap because apps are the
 * low-churn side of the scale model.
 */
import { useMemo } from "react";
import { Link, useParams } from "react-router-dom";
import { loadError, useObject, useUsageList } from "@/api/useWatchedList";
import { appsOnNode, type NodeApp } from "@/api/replicas";
import { createdAt } from "@/api/types";
import { Breadcrumb, ErrorNote, KeyValues, PageHeader } from "@/components/page";
import { IconApps, IconArrowRight, IconNetworking, IconNodes } from "@/components/icons";
import {
  Card,
  Empty,
  Mono,
  Section,
  Spinner,
  Status,
  Age,
  formatBytes,
  formatCores,
  formatPercent,
} from "@/components/ui";
import { nodeState, utilization } from "./Nodes";

/**
 * Nodes are declared cluster-scoped, but nothing forces the namespace on the way in and
 * `Object::new` defaults it to "default" — so a Node registered by a real agent is at
 * `default/<name>`, not `/<name>`. `clusterScoped` resolves either.
 */
const CLUSTER_SCOPED = "";

/**
 * One resource cell: the measured figure, with the reservation beneath it as context.
 *
 * The two are different claims and the layout says so. A dash is not zero — it means
 * nothing measured this app's replicas here, and a `0` would assert they are idle.
 */
function Measured({ measured, reserved }: { measured: string | null; reserved: string | null }) {
  return (
    <>
      <div className={measured ? "" : "text-muted"}>{measured ?? "—"}</div>
      {reserved && <div className="text-xs text-muted">{reserved}</div>}
    </>
  );
}

export function NodeDetail() {
  const { name = "" } = useParams();
  // `allocation` is what makes the capacity panel real; without it the node reports
  // committing nothing.
  const query = useObject("nodes", CLUSTER_SCOPED, name, {
    allocation: true,
    clusterScoped: true,
  });
  const { data: node, isPending } = query;
  const error = loadError(query);
  const { items: apps, error: appsError, isPending: loadingApps } = useUsageList("apps");

  // Grouped by app, with what each reserves HERE. A flat list of replica names does not
  // answer the question this page exists for — what is this machine actually carrying.
  const onNode = useMemo(() => appsOnNode(apps, name), [apps, name]);
  const replicaCount = useMemo(
    () => onNode.reduce((n: number, a: NodeApp) => n + a.replicas.length, 0),
    [onNode],
  );

  // Error before pending: a query that never succeeded stays pending, so checking
  // pending first would show a spinner forever instead of what went wrong.
  if (error) {
    return (
      <div className="grid gap-4">
        <Breadcrumb to="/nodes" label="Nodes" />
        <Card className="p-4 text-sm text-bad">{(error as Error).message}</Card>
      </div>
    );
  }
  // `!node` as well as pending: `data` and `isPending` are separate values here, so the
  // compiler cannot infer one from the other.
  if (isPending || !node) return <Spinner label="Reading the node" />;

  const { tone, label } = nodeState(node);
  const util = utilization(node);
  const used = node.status?.ready && node.status.used;
  const gpu = node.status?.gpu_cores;
  const labels = Object.entries(node.metadata.labels ?? {});

  return (
    <div className="grid gap-4">
      <Breadcrumb to="/nodes" label="Nodes" />
      <PageHeader
        title={name}
        subtitle={node.status?.os_version ? `macOS ${node.status.os_version}` : undefined}
        actions={<Status tone={tone}>{label}</Status>}
      />

      <div className="grid gap-4 lg:grid-cols-2">
        <Section icon={<IconNodes size={15} />} title="Capacity">
          <KeyValues
            items={[
              [
                "CPU",
                node.status?.allocated
                  ? `${formatCores(node.status.allocated.cpu_cores)} of ${formatCores(
                      node.status?.cpu_cores ?? 0,
                    )} cores committed`
                  : `${formatCores(node.status?.cpu_cores ?? 0)} cores capacity`,
              ],
              [
                "Memory",
                node.status?.allocated
                  ? `${formatBytes(node.status.allocated.memory_bytes)} of ${formatBytes(
                      node.status?.memory_bytes ?? 0,
                    )} committed`
                  : `${formatBytes(node.status?.memory_bytes ?? 0)} capacity`,
              ],
              [
                "In use now",
                // The measured half. Distinct from everything else in this panel, which
                // is what was RESERVED — and on a cluster whose Apps declare no
                // resources, the only one of the two that says anything.
                !used ? "not reported" : !used.sampled
                  ? `CPU pending · ${formatBytes(used.memory_bytes)}`
                  : `${formatCores(used.cpu_percent / 100)} cores · ${formatBytes(
                      used.memory_bytes,
                    )} across ${used.sampled} sampled sandbox${used.sampled === 1 ? "" : "es"}`,
              ],
              [
                "Reserved",
                // Three different things that all look like "0%" if not distinguished:
                // the control plane not reporting, the apps declaring no request, and a
                // genuinely idle node.
                util === null
                  ? "not reported by this control plane"
                  : util === 0 && replicaCount > 0
                    ? "0% — the apps here declare no CPU or memory reservations"
                    : `${formatPercent(util * 100)} of capacity (dominant resource)`,
              ],
              ["GPU", gpu != null ? `${gpu} cores` : node.status?.gpu == null ? "—" : node.status.gpu ? "yes" : "no"],
              ["Sandboxes", node.status?.ready ? node.status.sandbox_count ?? 0 : "—"],
            ]}
          />
        </Section>

        <Section icon={<IconNetworking size={15} />} title="Network & liveness">
          <KeyValues
            items={[
              ["Address", node.status?.address || "—", true],
              ["Overlay subnet", node.status?.subnet || "—", true],
              ["Overlay endpoint", node.status?.overlay_endpoint || "—", true],
              [
                "Last heartbeat",
                node.status?.heartbeat_age_secs != null
                  ? `${node.status.heartbeat_age_secs}s ago`
                  : "never — this node is not reporting",
              ],
              ["Registered", <Age since={createdAt(node)} />],
            ]}
          />
        </Section>
      </div>

      <Section title="Labels">
        {labels.length === 0 ? (
          <Empty>
            No labels. An App&apos;s <Mono>placement</Mono> selector matches on these.
          </Empty>
        ) : (
          <div className="flex flex-wrap gap-2 px-4 py-3">
            {labels.map(([k, v]) => (
              <span key={k} className="rounded-full bg-surface-2 px-2.5 py-1 font-mono text-xs">
                {k}={v}
              </span>
            ))}
          </div>
        )}
      </Section>

      <Section
        icon={<IconApps size={15} />}
        title={appsError || loadingApps ? "Running here" : `Running here — ${onNode.length} app${onNode.length === 1 ? "" : "s"}, ${replicaCount} replica${replicaCount === 1 ? "" : "s"}`}
        actions={
          replicaCount > 0 ? (
            <Link
              to={`/replicas?node=${encodeURIComponent(name)}`}
              className="flex items-center gap-1 text-xs text-muted transition-colors hover:text-accent"
            >
              As replicas <IconArrowRight size={13} />
            </Link>
          ) : undefined
        }
      >
        {appsError ? <ErrorNote error={appsError} /> : loadingApps ? <Spinner /> : onNode.length === 0 ? (
          <Empty>
            {node.status?.ready
              ? "Nothing is placed here yet. The scheduler places work on the best-fitting eligible node — this one may be cordoned, or simply not the best fit."
              : "Nothing is placed here. A node that is not ready has its replicas rescheduled elsewhere."}
          </Empty>
        ) : (
          <table className="w-full">
            <thead>
              <tr className="text-[11px] uppercase tracking-wide text-muted">
                <th className="px-4 py-2 text-left font-medium">App</th>
                <th className="w-px whitespace-nowrap px-4 py-2 text-right font-medium">Replicas</th>
                <th className="w-px whitespace-nowrap px-4 py-2 text-right font-medium">CPU</th>
                <th className="w-px whitespace-nowrap px-4 py-2 text-right font-medium">Memory</th>
                <th className="w-px whitespace-nowrap px-4 py-2 text-right font-medium">
                  Share of node
                </th>
              </tr>
            </thead>
            <tbody>
              {onNode.map((a: NodeApp) => {
                // Share of this node's CPU, so a heavy tenant is obvious without
                // arithmetic. Measured where it exists and reserved otherwise: on a
                // cluster whose Apps declare no `resources`, the reserved share is 0
                // for every row, which says nothing about who is loading the machine.
                const cap = node.status?.cpu_cores ?? 0;
                const cpu = a.sampled ? a.usedCpuPercent : a.cpu * 100;
                const share = cpu != null && cap > 0 ? cpu / cap : null;
                return (
                  <tr
                    key={`${a.namespace}/${a.app}`}
                    className="border-t border-line transition-colors hover:bg-surface-2"
                  >
                    <td className="px-4 py-2.5 text-sm">
                      <Link
                        to={`/apps/${a.namespace}/${a.app}`}
                        className="font-medium transition-colors hover:text-accent"
                      >
                        {a.app}
                      </Link>
                      <div className="text-xs text-muted">
                        <Mono>{a.replicas.join(", ")}</Mono>
                      </div>
                    </td>
                    <td className="tnum w-px whitespace-nowrap px-4 py-2.5 text-right text-sm">
                      {a.replicas.length}
                    </td>
                    <td className="tnum w-px whitespace-nowrap px-4 py-2.5 text-right text-sm">
                      <Measured
                        measured={a.usedCpuPercent != null ? formatCores(a.usedCpuPercent / 100) : null}
                        reserved={a.cpu ? `${formatCores(a.cpu)} reserved` : null}
                      />
                    </td>
                    <td className="tnum w-px whitespace-nowrap px-4 py-2.5 text-right text-sm">
                      <Measured
                        measured={a.sampled > 0 ? formatBytes(a.usedMemoryBytes) : null}
                        reserved={a.memory ? `${formatBytes(a.memory)} reserved` : null}
                      />
                    </td>
                    <td className="w-px whitespace-nowrap px-4 py-2.5 text-right">
                      <span className="flex items-center justify-end gap-2">
                        <span className="h-1.5 w-12 overflow-hidden rounded-full bg-surface-3">
                          <span
                            className="block h-full rounded-full bg-accent transition-[width] duration-500"
                            style={{ width: `${Math.min(100, share ?? 0)}%` }}
                          />
                        </span>
                        <span className="tnum w-8 text-right text-xs text-muted">
                          {share == null ? "—" : formatPercent(share)}
                        </span>
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
        {/* Explained rather than left as blanks: an App with no `resources` block is not
            "unknown", it is unconstrained — the scheduler places it without counting it
            against this node, which is also why the committed figures above can read 0
            on a busy machine. */}
        {!appsError && onNode.length > 0 && (
          <p className="border-t border-line px-4 py-3 text-xs text-muted">
            {onNode.some((a) => a.sampled > 0)
              ? "CPU and memory are what these sandboxes are measured to be using, sampled by this node's agent."
              : "This node's agent reports no measurements yet."}{" "}
            {onNode.some((a) => !a.cpu && !a.memory) && (
              <>
                Apps showing no <strong className="font-medium">reserved</strong> figure
                declare no CPU or memory requests: the scheduler places them without
                reserving capacity, so they do not appear in the committed totals above —
                however busy they are.
              </>
            )}
          </p>
        )}
      </Section>

    </div>
  );
}
