// SPDX-License-Identifier: MIT

/**
 * Generic list and detail for **any** registered kind.
 *
 * fleet's kinds are dynamic: a `ResourceDefinition` POSTed at runtime becomes routable
 * at `/api/v1/{plural}` with the same verbs and watch, no server rebuild. A dashboard
 * that hardcoded a page per kind would be permanently one step behind that — a custom
 * kind would be invisible until someone shipped a new UI.
 *
 * So the rich pages (Apps, Nodes, Services, Events) are hand-built because their
 * semantics are worth it, and everything else — Volumes, Configs, Secrets, Namespaces,
 * NetworkPolicies, and every custom kind — is rendered from the envelope alone.
 */
import { useMemo, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "@/api/client";
import { loadError, useObject, useWatchedList } from "@/api/useWatchedList";
import { createdAt, type FleetObject } from "@/api/types";
import { toYaml } from "@/api/yaml";
import { IconResource } from "@/components/icons";
import { DataTable, type Column } from "@/components/DataTable";
import {
  Breadcrumb,
  CodeBlock,
  FilterInput,
  KeyValues,
  PageHeader,
  StreamBadge,
} from "@/components/page";
import { Card, Empty, Mono, Section, Spinner, Age } from "@/components/ui";

export function useKinds() {
  return useQuery({
    queryKey: ["kinds"],
    queryFn: () => api.kinds(),
    // The kind registry changes only when someone registers a ResourceDefinition.
    staleTime: 60_000,
  });
}

/**
 * A one-line summary of an object's spec, for the list's "Summary" column.
 *
 * Deliberately shallow: it shows scalar fields only, in declaration order, and stops
 * after a few. A custom kind can nest arbitrarily deep and rendering all of it would
 * produce a column that is unreadable and unbounded — the detail page is where the whole
 * object lives.
 */
export function summarize(spec: unknown, max = 3): string {
  if (spec == null || typeof spec !== "object") return "";
  const parts: string[] = [];
  for (const [k, v] of Object.entries(spec as Record<string, unknown>)) {
    if (parts.length >= max) break;
    if (v == null) continue;
    if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
      parts.push(`${k}=${v}`);
    } else if (Array.isArray(v) && v.every((x) => typeof x !== "object")) {
      parts.push(`${k}=[${v.join(",")}]`);
    }
  }
  return parts.join("  ");
}

/** The phase-like field a status carries, if it has one. */
function statusHint(o: FleetObject): string {
  const s = o.status;
  if (!s || typeof s !== "object") return "";
  const rec = s as Record<string, unknown>;
  for (const key of ["phase", "ready", "state", "cidr"]) {
    const v = rec[key];
    if (typeof v === "string" || typeof v === "boolean" || typeof v === "number") return String(v);
  }
  return "";
}

export function ResourceList() {
  const { plural = "" } = useParams();
  const navigate = useNavigate();
  const kinds = useKinds();
  const { items, isPending, error, stream } = useWatchedList(plural);
  const [filter, setFilter] = useState("");

  const kind = Array.isArray(kinds.data)
    ? kinds.data.find((k) => k.plural === plural)
    : undefined;

  const rows = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return items
      .filter(
        (o) =>
          !q ||
          o.metadata.name.toLowerCase().includes(q) ||
          o.metadata.namespace.toLowerCase().includes(q),
      )
      .sort((a, b) => a.metadata.name.localeCompare(b.metadata.name));
  }, [items, filter]);

  const columns: Column<FleetObject>[] = [
    { key: "name", header: "Name", render: (o) => <span className="font-medium">{o.metadata.name}</span> },
    // Namespace is dead weight on a cluster-scoped kind, where it is always empty.
    ...(kind?.namespaced === false
      ? []
      : [
          {
            key: "namespace",
            header: "Namespace",
            width: "10rem",
            render: (o: FleetObject) => <span className="text-muted">{o.metadata.namespace}</span>,
          },
        ]),
    { key: "summary", header: "Spec", render: (o) => <Mono>{summarize(o.spec)}</Mono> },
    {
      key: "status",
      header: "Status",
      width: "9rem",
      render: (o) => <Mono>{statusHint(o)}</Mono>,
    },
    { key: "age", header: "Age", width: "5rem", numeric: true, render: (o) => <Age since={createdAt(o)} /> },
  ];

  return (
    <div className="grid gap-4">
      <PageHeader
        icon={<IconResource size={20} />}
        title={kind?.kind ?? plural}
        subtitle={
          <>
            {items.length} object{items.length === 1 ? "" : "s"}
            {kind && ` · ${kind.namespaced ? "namespaced" : "cluster-scoped"}`} ·{" "}
            <Mono>/api/v1/{plural}</Mono>
          </>
        }
        actions={
          <>
            <FilterInput value={filter} onChange={setFilter} placeholder="Filter…" />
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
            rowKey={(o) => `${o.metadata.namespace}/${o.metadata.name}`}
            onRowClick={(o) =>
              navigate(`/r/${plural}/${o.metadata.namespace || "-"}/${o.metadata.name}`)
            }
            empty={filter ? "Nothing matches." : `No ${kind?.kind ?? plural} objects.`}
          />
        </Card>
      )}
    </div>
  );
}

export function ResourceDetail() {
  const { plural = "", namespace = "", name = "" } = useParams();
  // A cluster-scoped object has an empty namespace, which can't be a path segment — the
  // list links it as "-" and it is turned back here.
  const ns = namespace === "-" ? "" : namespace;
  const { data: kinds } = useKinds();
  const clusterScoped = Array.isArray(kinds) && kinds.some((k) => k.plural === plural && !k.namespaced);
  const query = useObject(plural, ns, name);
  const { data: obj, isPending } = query;
  const error = loadError(query);

  // Error before pending: a query that never succeeded stays pending, so checking
  // pending first would show a spinner forever instead of what went wrong.
  if (error) {
    return (
      <div className="grid gap-4">
        <Breadcrumb to={`/r/${plural}`} label={plural} />
        <Card className="p-4 text-sm text-bad">{(error as Error).message}</Card>
      </div>
    );
  }
  // `!obj` as well as pending: `data` and `isPending` are separate values here, so the
  // compiler cannot infer one from the other.
  if (isPending || !obj) return <Spinner />;

  const isSecret = obj.kind === "Secret";

  return (
    <div className="grid gap-4">
      <Breadcrumb to={`/r/${plural}`} label={plural} />
      <PageHeader
        title={name}
        subtitle={<Mono>{obj.kind}</Mono>}
      />

      <Section title="Metadata">
        <KeyValues
          items={[
            ["Name", obj.metadata.name, true],
            ["Namespace", clusterScoped || !obj.metadata.namespace ? "cluster-scoped" : obj.metadata.namespace, true],
            ["Kind", `${obj.kind} (${obj.apiVersion})`, true],
            ["Resource version", obj.metadata.resource_version],
            ["Age", <Age since={createdAt(obj)} />],
            [
              "Labels",
              Object.entries(obj.metadata.labels ?? {})
                .map(([k, v]) => `${k}=${v}`)
                .join("  ") || "none",
              true,
            ],
          ]}
        />
      </Section>

      <Section title="Spec">
        {isSecret ? (
          // A Secret's spec is stripped by the API on every read path; only the key names
          // come back. Showing an empty spec without saying why would look like a bug.
          <Empty>
            A Secret is write-only over the API — its sealed data never leaves the control
            plane. Keys:{" "}
            <Mono>
              {((obj.status as { keys?: string[] } | undefined)?.keys ?? []).join(", ") || "none"}
            </Mono>
          </Empty>
        ) : obj.spec == null ? (
          <Empty>No spec.</Empty>
        ) : (
          <CodeBlock maxHeight={320}>{toYaml(obj.spec)}</CodeBlock>
        )}
      </Section>

      <Section title="Status">
        {obj.status == null ? (
          <Empty>No status yet — no controller has reconciled this object.</Empty>
        ) : (
          <CodeBlock maxHeight={320}>{toYaml(obj.status)}</CodeBlock>
        )}
      </Section>

    </div>
  );
}
