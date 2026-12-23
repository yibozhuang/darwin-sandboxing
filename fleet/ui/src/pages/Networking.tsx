// SPDX-License-Identifier: MIT

/**
 * Networking — how a workload is reached, and by whom.
 *
 * Services, Ingresses and NetworkPolicies share a page because they are one story read
 * top to bottom: an Ingress opens an external port on every node and forwards to a
 * Service; the Service's endpoints are wherever that App's ready replicas currently are;
 * a NetworkPolicy says which Apps may reach it. Split into three nav entries they read
 * as unrelated lists of names.
 */
import { useMemo } from "react";
import { Link } from "react-router-dom";
import { useWatchedList } from "@/api/useWatchedList";
import type { Ingress, NetworkPolicy, Service } from "@/api/types";
import { IconNetworking } from "@/components/icons";
import { DataTable, type Column } from "@/components/DataTable";
import { PageHeader, StreamBadge } from "@/components/page";
import { Card, Empty, Mono, Pill, Section } from "@/components/ui";

export function Networking() {
  const services = useWatchedList("services");
  const ingresses = useWatchedList("ingresses");
  const policies = useWatchedList("networkpolicies");

  const serviceRows = useMemo(
    () => [...services.items].sort((a, b) => a.metadata.name.localeCompare(b.metadata.name)),
    [services.items],
  );
  const ingressRows = useMemo(
    () => [...ingresses.items].sort((a, b) => a.metadata.name.localeCompare(b.metadata.name)),
    [ingresses.items],
  );
  const policyRows = useMemo(
    () => [...policies.items].sort((a, b) => a.metadata.name.localeCompare(b.metadata.name)),
    [policies.items],
  );

  const serviceColumns: Column<Service>[] = [
    { key: "name", header: "Name", render: (s) => <span className="font-medium">{s.metadata.name}</span> },
    {
      key: "app",
      header: "App",
      render: (s) =>
        s.spec?.app ? (
          <Link
            to={`/apps/${s.metadata.namespace}/${s.spec.app}`}
            className="hover:text-accent hover:underline"
          >
            {s.spec.app}
          </Link>
        ) : (
          "—"
        ),
    },
    {
      key: "ports",
      header: "Ports",
      width: "8rem",
      render: (s) => <Mono>{(s.spec?.ports ?? []).join(", ") || "—"}</Mono>,
    },
    {
      key: "endpoints",
      header: "Endpoints",
      width: "8rem",
      numeric: true,
      render: (s) => {
        const n = s.status?.endpoints?.length ?? 0;
        // Zero endpoints on a Service that names an App means no replica is passing its
        // health check — the Service exists but nothing is behind it.
        return <Pill tone={n > 0 ? "ok" : "bad"}>{n}</Pill>;
      },
    },
    {
      key: "addrs",
      header: "Backing",
      render: (s) => {
        const addresses = s.status?.endpoints?.map((e) => e.address).join(" ");
        return <span title={addresses}><Mono>{addresses || "no ready replicas"}</Mono></span>;
      },
    },
  ];

  const ingressColumns: Column<Ingress>[] = [
    { key: "name", header: "Name", render: (i) => <span className="font-medium">{i.metadata.name}</span> },
    {
      key: "port",
      header: "External port",
      width: "10rem",
      numeric: true,
      render: (i) => <Mono>:{i.spec?.port}</Mono>,
    },
    { key: "service", header: "→ Service", render: (i) => <Mono>{i.spec?.service}</Mono> },
  ];

  const policyColumns: Column<NetworkPolicy>[] = [
    { key: "name", header: "Name", render: (p) => <span className="font-medium">{p.metadata.name}</span> },
    { key: "target", header: "Protects", width: "12rem", render: (p) => <Mono>{p.spec?.target}</Mono> },
    {
      key: "allow",
      header: "Reachable from",
      render: (p) => {
        if (p.spec?.allow_from == null && p.spec?.allow_to != null) return "unrestricted";
        const from = p.spec?.allow_from ?? [];
        // An empty allow list is not "no policy" — it is deny-all inbound, which is a
        // very different thing to see on a row and must not read as blank.
        return from.length > 0 ? (
          <Mono>{from.join(", ")}</Mono>
        ) : (
          <span className="text-bad">nothing (deny all inbound)</span>
        );
      },
    },
    {
      key: "egress",
      header: "May reach in cluster",
      render: (p) => p.spec?.allow_to == null
        ? "unrestricted"
        : <Mono>{p.spec.allow_to.join(", ") || "no apps"}</Mono>,
    },
  ];

  return (
    <div className="grid gap-4">
      <PageHeader
        icon={<IconNetworking size={20} />}
        title="Networking"
        subtitle="Stable names for an App's replicas, what is exposed outside the cluster, and who may reach what"
        actions={<StreamBadge state={services.stream} />}
      />

      {services.error ? (
        <Card className="p-4 text-sm text-bad">{(services.error as Error).message}</Card>
      ) : (
        <Section title={`Services (${serviceRows.length})`}>
          <DataTable
            rows={serviceRows}
            columns={serviceColumns}
            isPending={services.isPending}
            rowKey={(s) => `${s.metadata.namespace}/${s.metadata.name}`}
            empty="No services."
          />
        </Section>
      )}

      <Section title={`Ingresses (${ingressRows.length})`}>
        {ingresses.error ? (
          <Empty>{(ingresses.error as Error).message}</Empty>
        ) : (
          <DataTable
            rows={ingressRows}
            columns={ingressColumns}
            isPending={ingresses.isPending}
            rowKey={(i) => `${i.metadata.namespace}/${i.metadata.name}`}
            empty="Nothing is exposed outside the cluster."
          />
        )}
      </Section>

      <Section title={`Network policies (${policyRows.length})`}>
        {policies.error ? (
          <Empty>{(policies.error as Error).message}</Empty>
        ) : (
          <DataTable
            rows={policyRows}
            columns={policyColumns}
            isPending={policies.isPending}
            rowKey={(p) => `${p.metadata.namespace}/${p.metadata.name}`}
            empty="No policies — every App is reachable by every other (default allow)."
          />
        )}
      </Section>
    </div>
  );
}
