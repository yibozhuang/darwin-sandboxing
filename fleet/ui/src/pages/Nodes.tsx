// SPDX-License-Identifier: MIT

/**
 * The Node list — the page that has to survive 5000 rows.
 *
 * It asks for `?allocation=true`, which costs the control plane a walk of every App's
 * placement map. That is the one read here that isn't free, and it buys the column an
 * operator actually opens this page for: how full each node is.
 */
import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useWatchedList } from "@/api/useWatchedList";
import type { Node } from "@/api/types";
import { IconNodes } from "@/components/icons";
import { DataTable, type Column } from "@/components/DataTable";
import { FilterInput, PageHeader, StreamBadge } from "@/components/page";
import { Card, Status, formatBytes, formatCores, type Tone } from "@/components/ui";

/** Ready / cordoned / draining / down, as one label. A node can be ready *and*
 *  unschedulable — it keeps running what it has and takes nothing new. */
export function nodeState(n: Node): { tone: Tone; label: string } {
  if (!n.status?.ready) return { tone: "bad", label: "NotReady" };
  if (n.spec?.draining) return { tone: "warn", label: "Draining" };
  if (n.spec?.unschedulable) return { tone: "warn", label: "Cordoned" };
  return { tone: "ok", label: "Ready" };
}

/**
 * Dominant resource utilization, the same signal the scheduler bin-packs on — or `null`
 * when the control plane did not report an allocation.
 *
 * The distinction matters: this page asks for `?allocation=true`, and a server that
 * honours it always answers, sending zeros for an idle node. So a MISSING allocation
 * means the control plane is older than this dashboard and ignored the parameter.
 * Folding that into 0 would print "0% committed" on a node that is in fact full.
 */
export function utilization(n: Node): number | null {
  const alloc = n.status?.allocated;
  if (!alloc) return null;
  const cpu = n.status?.cpu_cores ? alloc.cpu_cores / n.status.cpu_cores : 0;
  const mem = n.status?.memory_bytes ? alloc.memory_bytes / n.status.memory_bytes : 0;
  return Math.min(1, Math.max(cpu, mem));
}

export function Nodes() {
  const navigate = useNavigate();
  const { items, isPending, error, stream } = useWatchedList("nodes", { allocation: true });
  const [filter, setFilter] = useState("");

  const rows = useMemo(() => {
    const q = filter.trim().toLowerCase();
    const matched = q
      ? items.filter(
          (n) =>
            n.metadata.name.toLowerCase().includes(q) ||
            Object.entries(n.metadata.labels ?? {}).some(([k, v]) =>
              `${k}=${v}`.toLowerCase().includes(q),
            ),
        )
      : items;
    // Unhealthy first, then by name — same reasoning as the App list.
    return [...matched].sort((a, b) => {
      const rank = (n: Node) => (!n.status?.ready ? 0 : n.spec?.unschedulable || n.spec?.draining ? 1 : 2);
      const d = rank(a) - rank(b);
      return d !== 0 ? d : a.metadata.name.localeCompare(b.metadata.name);
    });
  }, [items, filter]);

  const columns: Column<Node>[] = [
    { key: "name", header: "Name", render: (n) => <span className="font-medium">{n.metadata.name}</span> },
    {
      key: "status",
      header: "Status",
      width: "8rem",
      render: (n) => {
        const { tone, label } = nodeState(n);
        return <Status tone={tone}>{label}</Status>;
      },
    },
    {
      key: "sandboxes",
      header: "Sandboxes",
      width: "7rem",
      numeric: true,
      render: (n) => n.status?.sandbox_count ?? 0,
    },
    {
      key: "cpu",
      header: "CPU",
      width: "9rem",
      numeric: true,
      render: (n) => (
        <span className="text-muted">
          <span className="text-ink">
            {n.status?.allocated ? formatCores(n.status.allocated.cpu_cores) : "—"}
          </span>{" "}
          / {formatCores(n.status?.cpu_cores ?? 0)}
        </span>
      ),
    },
    {
      key: "memory",
      header: "Memory",
      width: "11rem",
      numeric: true,
      render: (n) => (
        <span className="text-muted">
          <span className="text-ink">
            {n.status?.allocated ? formatBytes(n.status.allocated.memory_bytes) : "—"}
          </span>{" "}
          / {formatBytes(n.status?.memory_bytes ?? 0)}
        </span>
      ),
    },
    { key: "used", header: "Used", width: "6rem", numeric: true, render: (n) => <UtilBar node={n} /> },
  ];

  return (
    <div className="grid gap-4">
      <PageHeader
        icon={<IconNodes size={20} />}
        title="Nodes"
        subtitle={`${items.length} registered · ${items.filter((n) => n.status?.ready).length} ready`}
        actions={
          <>
            <FilterInput value={filter} onChange={setFilter} placeholder="Filter nodes…" />
            <StreamBadge state={stream} />
          </>
        }
      />
      {error ? (
        <Card className="p-4 text-sm text-bad">{(error as Error).message}</Card>
      ) : (
        <Card className="overflow-hidden">
          <DataTable
            rows={rows}
            columns={columns}
            isPending={isPending}
            rowKey={(n) => n.metadata.name}
            onRowClick={(n) => navigate(`/nodes/${n.metadata.name}`)}
            emptyIcon={<IconNodes size={22} />}
            empty={filter ? "No node matches that filter." : "No nodes have joined."}
          />
        </Card>
      )}
    </div>
  );
}

function UtilBar({ node }: { node: Node }) {
  const util = utilization(node);
  if (util === null) {
    return (
      <span className="text-xs text-muted" title="This control plane does not report allocation">
        —
      </span>
    );
  }
  const pct = util * 100;
  const tone = pct >= 90 ? "bg-bad" : pct >= 75 ? "bg-warn" : "bg-accent";
  return (
    <span className="flex items-center justify-end gap-2" title={`${pct.toFixed(0)}% committed`}>
      <span className="h-1.5 w-10 overflow-hidden rounded-full bg-surface-2">
        <span className={`block h-full rounded-full ${tone}`} style={{ width: `${pct}%` }} />
      </span>
      <span className="tnum w-8 text-right text-xs text-muted">{pct.toFixed(0)}%</span>
    </span>
  );
}
