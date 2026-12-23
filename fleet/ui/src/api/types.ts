// SPDX-License-Identifier: MIT

/**
 * The typed view of the fleet API.
 *
 * Everything here is built on `schema.d.ts`, which is generated from
 * `fleet/docs/openapi.yaml` — which is itself generated from the Rust types by
 * `make openapi`. So the chain is: change `AppSpec` in Rust -> `make openapi` ->
 * `npm run gen:api` -> `tsc` fails here if this file assumed the old shape. That is the
 * entire reason this UI is in TypeScript.
 *
 * What generation *can't* give us is the envelope's `spec`/`status`, which are
 * free-form JSON on the server (that genericity is what lets a custom kind be served
 * with no server rebuild). So this file re-attaches the typed specs to the envelope by
 * hand — the one seam where a mistake is possible, kept small and in one place.
 */
import type { components } from "./schema";

type Schemas = components["schemas"];

export type Metadata = Schemas["Metadata"];
export type Allocation = Schemas["Allocation"];
export type Summary = Schemas["Summary"];
export type DegradedApp = Schemas["DegradedApp"];
export type Warning = Schemas["Warning"];

export type AppSpec = Schemas["AppSpec"];
export type AppStatus = Schemas["AppStatus"];
export type NodeSpec = Schemas["NodeSpec"];
export type NodeStatus = Schemas["NodeStatus"] & { gpu_cores?: number | null };
export type ServiceSpec = Schemas["ServiceSpec"];
export type IngressSpec = Schemas["IngressSpec"];
export type NetworkPolicySpec = Schemas["NetworkPolicySpec"];
export type ConfigSpec = Schemas["ConfigSpec"];
export type VolumeSpec = Schemas["VolumeSpec"];

/** The uniform envelope every resource is stored and served in. */
export interface FleetObject<Spec = unknown, Status = unknown> {
  apiVersion: string;
  kind: string;
  metadata: Metadata;
  // Explicitly `| undefined`. Both halves are genuinely absent on the wire — an object
  // that has never been through a controller has no `status` at all — and under
  // `exactOptionalPropertyTypes` an optional property cannot be *assigned* undefined
  // unless its type says so.
  spec?: Spec | undefined;
  status?: Status | undefined;
}

/** A list response. `continue` is present only when `?limit=` truncated it. */
export interface ObjectList<T extends FleetObject = FleetObject> {
  kind: string;
  apiVersion: string;
  items: T[];
  resource_version: number;
  /** Absent on the last page. */
  continue?: string | undefined;
}

/** A `?watch=true` frame. The server tags it `type` + `object`. */
export type WatchEventType = "ADDED" | "MODIFIED" | "DELETED";
export interface WatchEvent<T extends FleetObject = FleetObject> {
  type: WatchEventType;
  object: T;
}

/** One entry from `GET /api/v1/kinds` — how the UI learns about custom kinds. */
export interface KindInfo {
  kind: string;
  apiVersion: string;
  namespaced: boolean;
  plural: string;
}

export type App = FleetObject<AppSpec, AppStatus>;
export type Node = FleetObject<NodeSpec, NodeStatus>;
export type Service = FleetObject<ServiceSpec, { endpoints?: { replica: string; address: string }[] }>;
export type Ingress = FleetObject<IngressSpec>;
export type NetworkPolicy = FleetObject<NetworkPolicySpec>;
export type ConfigObject = FleetObject<ConfigSpec>;
export type Volume = FleetObject<VolumeSpec, { phase?: string; attachments?: Record<string, string> }>;
/** A Secret's spec is stripped on read; only the key NAMES come back. */
export type Secret = FleetObject<Record<string, never>, { keys?: string[] }>;

export interface EventSpec {
  type?: "Normal" | "Warning";
  reason?: string;
  message?: string;
  involvedObject?: { kind?: string; name?: string };
}
export type ClusterEvent = FleetObject<EventSpec>;

/**
 * Plural -> the object type served at `/api/v1/<plural>`. Lets `list("apps")` return
 * `App[]` with no cast at the call site. A plural that isn't here (a custom kind) still
 * works and lands on the generic `FleetObject`.
 */
export interface KindTypes {
  apps: App;
  nodes: Node;
  services: Service;
  ingresses: Ingress;
  networkpolicies: NetworkPolicy;
  configs: ConfigObject;
  secrets: Secret;
  volumes: Volume;
  events: ClusterEvent;
}
export type Plural = keyof KindTypes;
export type ObjectOf<P extends string> = P extends Plural ? KindTypes[P] : FleetObject;

/** An App is healthy when every replica it wants is actually ready. */
export function appReady(app: App): { ready: number; desired: number; healthy: boolean } {
  const desired = app.spec?.replicas ?? 1;
  const ready = app.status?.readyReplicas ?? 0;
  return { ready, desired, healthy: desired > 0 && ready >= desired };
}

/**
 * Unix seconds from `metadata.creation_timestamp`.
 *
 * Note the shape: snake_case, and a *string* of unix seconds rather than RFC 3339. Both
 * are easy to get wrong silently — reading `creationTimestamp` yields `undefined` and
 * renders a blank column rather than an error.
 */
export function createdAt(o: FleetObject): number {
  const raw = o.metadata.creation_timestamp;
  const n = raw ? Number(raw) : NaN;
  return Number.isFinite(n) ? n : 0;
}
