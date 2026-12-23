// SPDX-License-Identifier: MIT

/**
 * One App: what it asks for, where its replicas landed, and what they are doing.
 *
 * The placement map is the interesting part. fleet has no per-sandbox object — an App's
 * placement is one compact `{replica: node}` map in its status, which is what keeps
 * object count tied to apps rather than sandboxes. So this page is the only place a
 * replica is visible at all.
 */
import { useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "@/api/client";
import { loadError, useObject, useWatchedList } from "@/api/useWatchedList";
import { appReady, createdAt, type ClusterEvent } from "@/api/types";
import { Breadcrumb, CodeBlock, ErrorNote, KeyValues, PageHeader } from "@/components/page";
import {
  Button,
  Card,
  Empty,
  Mono,
  Pill,
  Section,
  Spinner,
  Status,
  Age,
  formatBytes,
} from "@/components/ui";

export function AppDetail() {
  const { namespace = "default", name = "" } = useParams();
  const query = useObject("apps", namespace, name);
  const { data: app, isPending } = query;
  const error = loadError(query);

  // Error before pending: a query that never succeeded stays pending, so checking
  // pending first would show a spinner forever instead of what went wrong.
  if (error) {
    return (
      <div className="grid gap-4">
        <Breadcrumb to="/apps" label="Apps" />
        <Card className="p-4 text-sm text-bad">{(error as Error).message}</Card>
      </div>
    );
  }
  // `!app` as well as pending: `data` and `isPending` are separate values here, so the
  // compiler cannot infer one from the other.
  if (isPending || !app) return <Spinner label="Reading the app" />;

  const { ready, desired, healthy } = appReady(app);
  const placement = app.status?.placement ?? {};
  const placed = Object.entries(placement).sort(([a], [b]) => a.localeCompare(b));
  const pending = desired - placed.length;
  const spec = app.spec;

  // A roll in flight, or a canary holding one part-way. `updatedReplicas` is what the
  // nodes report running the current spec, so "3/4 rolled" is observed, not assumed —
  // and an App stuck below its target is exactly what an operator opens this page for.
  const updated = app.status?.updatedReplicas;
  const rolling = app.status?.rolling ?? [];
  const canaryLimit =
    spec?.canary == null || spec.canary >= 100
      ? desired
      : Math.min(desired, Math.ceil((desired * spec.canary) / 100));
  const rollout =
    updated != null && desired > 0 && updated < desired
      ? rolling.length > 0
        ? `rolling ${updated}/${desired}`
        : updated >= canaryLimit && canaryLimit < desired
          ? `canary held ${updated}/${desired}`
          : `${updated}/${desired} on this spec`
      : null;

  return (
    <div className="grid gap-4">
      <Breadcrumb to="/apps" label="Apps" />
      <PageHeader
        title={name}
        subtitle={
          <>
            {namespace === "default" ? "default namespace" : `namespace ${namespace}`} ·{" "}
            <Mono>{spec?.image}</Mono>
          </>
        }
        actions={
          <div className="flex items-center gap-2">
            {rollout && <Pill tone="warn">{rollout}</Pill>}
            <Pill tone={!desired ? "muted" : healthy ? "ok" : ready === 0 ? "bad" : "warn"}>
              {desired ? `${ready}/${desired} ready` : "Scaled to zero"}
            </Pill>
          </div>
        }
      />

      <div className="grid gap-4 lg:grid-cols-2">
        <Section title="Spec">
          <KeyValues
            items={[
              ["Image", spec?.image ?? "—", true],
              ["Replicas", desired],
              [
                "Resources",
                [
                  spec?.resources?.cpu && `${spec.resources.cpu} cpu`,
                  spec?.resources?.memory && formatBytes(spec.resources.memory),
                  spec?.resources?.gpu && "GPU",
                ].filter(Boolean).join(" · ") || "unconstrained",
              ],
              ["Ports", (spec?.ports ?? []).join(", ") || "—", true],
              [
                "Placement",
                Object.entries(spec?.placement ?? {})
                  .map(([k, v]) => `${k}=${v}`)
                  .join(", ") || "anywhere",
                true,
              ],
              [
                "Affinity",
                [
                  (spec?.affinity?.with ?? []).length
                    ? `with ${spec!.affinity!.with!.join(", ")}`
                    : "",
                  (spec?.affinity?.awayFrom ?? []).length
                    ? `away from ${spec!.affinity!.awayFrom!.join(", ")}`
                    : "",
                ]
                  .filter(Boolean)
                  .join(" · ") + (spec?.affinity?.required ? " (required)" : "") || "none",
                true,
              ],
              ["Priority", spec?.priority ?? 0],
              [
                "Rollout",
                `max_unavailable ${spec?.max_unavailable ?? 1} · max_surge ${
                  spec?.max_surge ?? 0
                }${spec?.canary != null ? ` · canary ${spec.canary}%` : ""}`,
              ],
              [
                "Health probe",
                spec?.health
                  ? `${spec.health.path ?? "tcp"} on :${spec.health.port}`
                  : "none (readiness assumed)",
                true,
              ],
              ["Age", <Age since={createdAt(app)} />],
            ]}
          />
        </Section>

        <Section
          title="Replicas"
          actions={
            pending > 0 ? (
              <span className="text-xs text-bad">{pending} unplaced</span>
            ) : undefined
          }
        >
          {!desired && !placed.length ? (
            <Empty>No replicas requested.</Empty>
          ) : placed.length === 0 ? (
            <Empty>
              Nothing placed. The scheduler found no node that fits — check capacity and the
              placement selector.
            </Empty>
          ) : (
            <div>
              {placed.map(([replica, node]) => (
                <div
                  key={replica}
                  className="flex items-center gap-3 border-b border-line px-4 py-2 text-sm last:border-b-0"
                >
                  <Mono>{replica}</Mono>
                  <Link
                    to={`/nodes/${node}`}
                    className="ml-auto text-muted hover:text-accent hover:underline"
                  >
                    <Mono>{node}</Mono>
                  </Link>
                </div>
              ))}
            </div>
          )}
        </Section>
      </div>

      <AppLogs namespace={namespace} name={name} />
      <RelatedEvents namespace={namespace} name={name} />

    </div>
  );
}

/**
 * Replica output, proxied by the control plane to the node running each replica.
 *
 * Fetched on demand rather than on page load: it goes out to every node the App is on,
 * and an operator opening a detail page usually wants the placement, not the logs.
 */
function AppLogs({ namespace, name }: { namespace: string; name: string }) {
  const [open, setOpen] = useState(false);
  const logs = useQuery({
    queryKey: ["logs", namespace, name],
    queryFn: () => api.logs(namespace, name),
    enabled: open,
    refetchInterval: open ? 5_000 : false,
  });

  return (
    <Section
      title="Logs"
      actions={
        <Button onClick={() => setOpen((v) => !v)}>{open ? "Stop" : "Fetch logs"}</Button>
      }
    >
      {!open ? (
        <Empty>Every replica&apos;s output, fetched from the nodes running them.</Empty>
      ) : logs.isPending ? (
        <Spinner label="Fetching from the nodes" />
      ) : logs.error ? (
        <div className="px-4 py-3 text-sm text-bad">{(logs.error as Error).message}</div>
      ) : logs.data?.trim() ? (
        <CodeBlock>{logs.data}</CodeBlock>
      ) : (
        <Empty>No output yet.</Empty>
      )}
    </Section>
  );
}

/** Events naming this App — the "why is it doing that" surface. */
function RelatedEvents({ namespace, name }: { namespace: string; name: string }) {
  const { items, error, isPending } = useWatchedList("events");

  const related = useMemo(() => {
    return items
      .filter((e: ClusterEvent) => {
        const io = e.spec?.involvedObject;
        return io?.kind === "App" && io?.name === name && e.metadata.namespace === namespace;
      })
      .sort((a, b) => createdAt(b) - createdAt(a))
      .slice(0, 25);
  }, [items, namespace, name]);

  return (
    <Section title="Events">
      {error ? <ErrorNote error={error} /> : isPending ? <Spinner /> : related.length === 0 ? (
        <Empty>Nothing recorded for this app.</Empty>
      ) : (
        related.map((e) => (
          <div
            key={e.metadata.name}
            className="flex gap-3 border-b border-line px-4 py-2 text-sm last:border-b-0"
          >
            <span className="tnum w-12 shrink-0 text-muted"><Age since={createdAt(e)} /></span>
            <span className="w-40 shrink-0">
              <Status tone={e.spec?.type === "Warning" ? "warn" : "muted"}>
                {e.spec?.reason}
              </Status>
            </span>
            <span className="min-w-0 flex-1 break-words">{e.spec?.message}</span>
          </div>
        ))
      )}
    </Section>
  );
}
