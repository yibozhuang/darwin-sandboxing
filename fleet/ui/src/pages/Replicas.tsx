// SPDX-License-Identifier: MIT

/**
 * Every replica in the cluster, and the node it landed on.
 *
 * This is the one view that answers "where is everything running" without opening an App
 * or a Node. It is derived — fleet has no Replica object (see `api/replicas.ts`) — from
 * the App list this page already fetches, so it costs one read, not one per replica.
 */
import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useWatchedList } from "@/api/useWatchedList";
import { deriveReplicas, type Replica } from "@/api/replicas";
import { DataTable, type Column } from "@/components/DataTable";
import { FilterInput, PageHeader, StreamBadge } from "@/components/page";
import { IconApps } from "@/components/icons";
import { Card, Mono, Pill, formatBytes, formatCores } from "@/components/ui";

/**
 * A measured figure over the reservation it should not be confused with. An em dash
 * means unmeasured — an agent that does not sample, or a sandbox that is not running —
 * which is never the same claim as zero.
 */
function Usage({ measured, reserved }: { measured: string | null; reserved: string | null }) {
  return (
    <>
      <div className={measured ? "" : "text-muted"}>{measured ?? "—"}</div>
      {reserved && <div className="text-xs text-muted">{reserved}</div>}
    </>
  );
}

export function Replicas() {
  const { items, isPending, error, stream } = useWatchedList("apps");
  const [params, setParams] = useSearchParams();
  const [filter, setFilter] = useState("");

  // `?node=` / `?app=` so the Node and App pages can link straight into a scoped view
  // rather than making the reader re-filter by hand.
  const nodeFilter = params.get("node") ?? "";
  const appFilter = params.get("app") ?? "";

  const all = useMemo(() => deriveReplicas(items), [items]);

  const rows = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return all.filter((r) => {
      if (nodeFilter && r.node !== nodeFilter) return false;
      if (appFilter && r.app !== appFilter) return false;
      if (!q) return true;
      return [r.name, r.app, r.node, r.image, r.namespace].some((s) =>
        s.toLowerCase().includes(q),
      );
    });
  }, [all, filter, nodeFilter, appFilter]);

  const nodes = useMemo(() => new Set(rows.map((r) => r.node)).size, [rows]);

  const columns: Column<Replica>[] = [
    {
      key: "name",
      header: "Replica",
      render: (r) => <span className="font-medium">{r.name}</span>,
    },
    {
      key: "app",
      header: "App",
      width: "12rem",
      render: (r) => (
        <Link
          to={`/apps/${r.namespace}/${r.app}`}
          className="text-muted transition-colors hover:text-accent"
        >
          {r.app}
        </Link>
      ),
    },
    {
      key: "node",
      header: "Node",
      width: "16rem",
      render: (r) => (
        <Link to={`/nodes/${r.node}`} className="transition-colors hover:text-accent">
          <Mono>{r.node}</Mono>
        </Link>
      ),
    },
    { key: "image", header: "Image", render: (r) => <Mono>{r.image}</Mono> },
    // Measured first, reserved beneath it. This is the one view where the distinction is
    // unavoidable: a replica reserving nothing and a replica doing nothing look identical
    // if only the reservation is shown, and they are opposite situations.
    {
      key: "cpu",
      header: "CPU",
      width: "7rem",
      numeric: true,
      render: (r) => (
        <Usage
          measured={r.usage && r.usage.cpu_percent != null ? formatCores(r.usage.cpu_percent / 100) : null}
          reserved={r.cpu ? `${formatCores(r.cpu)} reserved` : null}
        />
      ),
    },
    {
      key: "mem",
      header: "Memory",
      width: "8rem",
      numeric: true,
      render: (r) => (
        <Usage
          measured={r.usage ? formatBytes(r.usage.memory_bytes) : null}
          reserved={r.memory ? `${formatBytes(r.memory)} reserved` : null}
        />
      ),
    },
    {
      key: "procs",
      header: "Procs",
      width: "5rem",
      numeric: true,
      // A sandbox is a process tree, not a process. Seeing the count is how a workload
      // that is forking hard becomes visible before it exhausts the machine.
      render: (r) =>
        r.usage ? <span>{r.usage.processes}</span> : <span className="text-muted">—</span>,
    },
    {
      key: "app-health",
      header: "App ready",
      width: "7rem",
      numeric: true,
      // The App's readiness, not this replica's: the API publishes a ready COUNT, never
      // which replicas it refers to, and inventing a per-row verdict would be a lie.
      render: (r) => (
        <Pill tone={r.appReady >= r.appDesired && r.appDesired > 0 ? "ok" : r.appReady === 0 ? "bad" : "warn"}>
          {r.appReady}/{r.appDesired}
        </Pill>
      ),
    },
  ];

  const scoped = nodeFilter || appFilter;

  return (
    <div className="grid gap-4">
      <PageHeader
        icon={<IconApps size={20} />}
        title="Replicas"
        subtitle={
          scoped ? (
            <>
              {rows.length} on <Mono>{nodeFilter || appFilter}</Mono> ·{" "}
              <button
                onClick={() => setParams({})}
                className="underline transition-colors hover:text-accent"
              >
                clear filter
              </button>
            </>
          ) : (
            `${rows.length} placed across ${nodes} node${nodes === 1 ? "" : "s"}`
          )
        }
        actions={
          <>
            <FilterInput value={filter} onChange={setFilter} placeholder="Filter replicas…" />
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
            rowKey={(r) => `${r.namespace}/${r.name}`}
            maxHeight={620}
            emptyIcon={<IconApps size={22} />}
            empty={
              filter || scoped
                ? "No replica matches."
                : "Nothing is placed. Deploy an app, or check that a node is ready."
            }
          />
        </Card>
      )}
      <p className="px-1 text-xs text-muted">
        Derived from each App&apos;s placement map — fleet has no per-replica object, which
        is what keeps object count tied to apps rather than sandboxes. Readiness is
        reported per App, so it is shown per App here rather than guessed per replica. CPU
        and memory are <strong className="font-medium">measured</strong> — sampled from
        each sandbox&apos;s process group by its node&apos;s agent — with whatever the App
        reserves shown beneath. An em dash means nothing measured that replica, which is
        not the same as an idle one.
      </p>
    </div>
  );
}
