// SPDX-License-Identifier: MIT

/**
 * Objects as YAML, for reading.
 *
 * `js-yaml` and a `<pre>` — no editor. The dashboard is read-only (see fleet/docs/ui.md),
 * so the only thing YAML is needed for is showing an object the way `fleet get -o yaml`
 * would. A code editor would cost more than the whole rest of the bundle to render text
 * nobody can change.
 */
import { dump } from "js-yaml";

export function toYaml(value: unknown): string {
  // `noRefs` because YAML anchors are correct but unreadable — an object graph that
  // repeats a value would otherwise print `*ref_0` where a human wants the value.
  return dump(value, { noRefs: true, lineWidth: 100, sortKeys: false });
}
