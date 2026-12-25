/**
 * Permission check of the dashboard, the same rules as sx-api
 * (`crates/sx-core/src/entity/permission.rs`):
 *
 *   - `*` on either half of a held permission matches anything there;
 *   - plural and older spellings (`findings:update`) mean the current ones
 *     (`finding:write`).
 */
const RESOURCE_ALIASES: Readonly<Record<string, string>> = {
  findings: "finding",
  engagements: "engagement",
  assets: "asset",
  scans: "scan",
  reports: "report",
};

const ACTION_ALIASES: Readonly<Record<string, string>> = {
  "finding:update": "write",
  "engagement:create": "write",
  "report:render": "write",
  "risk:calculate": "read",
};

function canonical(permission: string): readonly [string, string] | null {
  const [resource, action, ...rest] = permission.split(":");
  if (resource === undefined || action === undefined || rest.length > 0) {
    return null;
  }
  const name = RESOURCE_ALIASES[resource] ?? resource;
  return [name, ACTION_ALIASES[`${name}:${action}`] ?? action];
}

export function hasPermission(permissions: readonly string[], needle: string): boolean {
  const need = canonical(needle);
  if (need === null) {
    return false;
  }
  return permissions.some((p) => {
    const held = canonical(p);
    return (
      held !== null &&
      (held[0] === "*" || held[0] === need[0]) &&
      (held[1] === "*" || held[1] === need[1])
    );
  });
}
