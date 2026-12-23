// SPDX-License-Identifier: MIT

/**
 * The App list: what is deployed, and whether it is actually running.
 */
import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useWatchedList } from "@/api/useWatchedList";
import { appReady, createdAt, type App } from "@/api/types";
import { IconApps } from "@/components/icons";
import { DataTable, type Column } from "@/components/DataTable";
import { FilterInput, PageHeader, StreamBadge } from "@/components/page";
import { Card, Mono, Pill, Age } from "@/components/ui";

export function Apps() {
  const navigate = useNavigate();
  const { items, isPending, error, stream } = useWatchedList("apps");
  const [filter, setFilter] = useState("");

  const rows = useMemo(() => {
    const q = filter.trim().toLowerCase();
    const matched = q
      ? items.filter(
          (a) =>
            a.metadata.name.toLowerCase().includes(q) ||
            a.metadata.namespace.toLowerCase().includes(q) ||
            (a.spec?.image ?? "").toLowerCase().includes(q),
        )
      : items;
    // Unhealthy first — the reason to open this page is usually that something is wrong,
    // and an alphabetical sort buries it. Ties break by name so the order is stable
    // while the list updates underneath.
    return [...matched].sort((a, b) => {
      const ha = appReady(a).healthy ? 1 : 0;
      const hb = appReady(b).healthy ? 1 : 0;
      if (ha !== hb) return ha - hb;
      return a.metadata.name.localeCompare(b.metadata.name);
    });
  }, [items, filter]);

  const columns: Column<App>[] = [
    {
      key: "name",
      header: "Name",
      render: (a) => (
        <span className="font-medium">
          {a.metadata.namespace === "default"
            ? a.metadata.name
            : `${a.metadata.namespace}/${a.metadata.name}`}
        </span>
      ),
    },
    {
      key: "ready",
      header: "Ready",
      width: "9rem",
      numeric: true,
      render: (a) => {
        const { ready, desired, healthy } = appReady(a);
        if (!desired) return <Pill tone="muted">Scaled to zero</Pill>;
        return (
          <Pill tone={healthy ? "ok" : ready === 0 ? "bad" : "warn"}>
            {ready}/{desired}
          </Pill>
        );
      },
    },
    {
      key: "scheduled",
      header: "Placed",
      width: "6rem",
      numeric: true,
      render: (a) => {
        const placed = a.status?.scheduledReplicas ?? 0;
        const { desired } = appReady(a);
        // Below desired means the scheduler found nowhere to put them — a different
        // failure from placed-but-not-starting, and the one that needs capacity.
        return <span className={placed < desired ? "text-bad" : ""}>{placed}</span>;
      },
    },
    { key: "image", header: "Image", render: (a) => <Mono>{a.spec?.image}</Mono> },
    {
      key: "ports",
      header: "Ports",
      width: "7rem",
      render: (a) => <Mono>{(a.spec?.ports ?? []).join(", ") || "—"}</Mono>,
    },
    {
      key: "age",
      header: "Age",
      width: "5rem",
      numeric: true,
      render: (a) => <Age since={createdAt(a)} />,
    },
  ];

  return (
    <div className="grid gap-4">
      <PageHeader
        icon={<IconApps size={20} />}
        title="Apps"
        subtitle={`${items.length} in the cluster`}
        actions={
          <>
            <FilterInput value={filter} onChange={setFilter} placeholder="Filter apps…" />
            <StreamBadge state={stream} />
          </>
        }
      />
      {error ? (
        <Card className="p-4 text-sm text-bad">{(error as Error).message}</Card>
      ) : (
        <Card className="overflow-x-auto">
          <DataTable
            rows={rows}
            columns={columns}
            isPending={isPending}
            rowKey={(a) => `${a.metadata.namespace}/${a.metadata.name}`}
            onRowClick={(a) => navigate(`/apps/${a.metadata.namespace}/${a.metadata.name}`)}
            emptyIcon={<IconApps size={22} />}
            empty={filter ? "No app matches that filter." : "No apps deployed."}
          />
        </Card>
      )}
    </div>
  );
}
