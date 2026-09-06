// SPDX-License-Identifier: MIT

/**
 * The event stream — "why is my app doing that".
 *
 * Events are TTL'd by the control plane, so this is a recent window, not an audit log.
 */
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useWatchedList } from "@/api/useWatchedList";
import { createdAt, type ClusterEvent } from "@/api/types";
import { IconEvents } from "@/components/icons";
import { DataTable, type Column } from "@/components/DataTable";
import { FilterInput, PageHeader, StreamBadge } from "@/components/page";
import { Button, Card, Mono, Status, formatAge } from "@/components/ui";

export function Events() {
  const { items, isPending, error, stream } = useWatchedList("events");
  const [filter, setFilter] = useState("");
  const [warningsOnly, setWarningsOnly] = useState(false);

  const rows = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return items
      .filter((e) => !warningsOnly || e.spec?.type === "Warning")
      .filter((e) => {
        if (!q) return true;
        const io = e.spec?.involvedObject;
        return [e.spec?.reason, e.spec?.message, io?.kind, io?.name, e.metadata.namespace]
          .filter(Boolean)
          .some((s) => String(s).toLowerCase().includes(q));
      })
      // Newest first: an event stream is read from the top.
      .sort((a, b) => createdAt(b) - createdAt(a));
  }, [items, filter, warningsOnly]);

  const warnings = items.filter((e) => e.spec?.type === "Warning").length;

  const columns: Column<ClusterEvent>[] = [
    {
      key: "age",
      header: "Age",
      width: "4.5rem",
      numeric: true,
      render: (e) => formatAge(createdAt(e)),
    },
    {
      key: "reason",
      header: "Reason",
      width: "12rem",
      render: (e) => (
        <Status tone={e.spec?.type === "Warning" ? "warn" : "muted"}>{e.spec?.reason}</Status>
      ),
    },
    {
      key: "object",
      header: "Object",
      width: "16rem",
      render: (e) => {
        const io = e.spec?.involvedObject;
        if (!io?.kind || !io.name) return "—";
        const to =
          io.kind === "App"
            ? `/apps/${e.metadata.namespace}/${io.name}`
            : io.kind === "Node"
              ? `/nodes/${io.name}`
              : null;
        const label = (
          <Mono>
            {io.kind}/{io.name}
          </Mono>
        );
        return to ? (
          <Link to={to} className="hover:text-accent hover:underline">
            {label}
          </Link>
        ) : (
          label
        );
      },
    },
    { key: "message", header: "Message", render: (e) => e.spec?.message },
  ];

  return (
    <div className="grid gap-4">
      <PageHeader
        icon={<IconEvents size={20} />}
        title="Events"
        subtitle={`${items.length} recent · ${warnings} warning${warnings === 1 ? "" : "s"}`}
        actions={
          <>
            <Button
              onClick={() => setWarningsOnly((v) => !v)}
              variant={warningsOnly ? "primary" : "default"}
            >
              Warnings only
            </Button>
            <FilterInput value={filter} onChange={setFilter} placeholder="Filter events…" />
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
            rowKey={(e) => `${e.metadata.namespace}/${e.metadata.name}`}
            maxHeight={640}
            emptyIcon={<IconEvents size={22} />}
            empty={
              warningsOnly || filter ? "Nothing matches." : "No events. The control plane is quiet."
            }
          />
        </Card>
      )}
    </div>
  );
}
