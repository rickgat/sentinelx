/**
 * Shared API types — mirror the sx-api OpenAPI schema as of phase 1.
 *
 * Wider enumerations than the backend currently emits are deliberate:
 * extra states (e.g. `scheduled`, `aborted`) are tolerated so future
 * backend additions don't break the client at compile time. Trim later
 * when the contract is frozen.
 */

import type { EngagementIntensity } from "./engagement-intensity";

export type { EngagementIntensity } from "./engagement-intensity";

export type EngagementStatus =
  | "draft"
  | "scheduled"
  | "active"
  | "paused"
  | "completed"
  | "aborted"
  | "cancelled";

export interface Engagement {
  id: string;
  tenant_id: string;
  name: string;
  description?: string;
  scopes: string[];
  status: EngagementStatus;
  /** Scan-intensity ceiling; absent on payloads from older backends. */
  max_intensity?: EngagementIntensity;
  /** Subject of the principal that created the engagement (four-eyes rule). */
  created_by?: string;
  /** Approval ledger — one entry per approver. */
  approvals?: EngagementApproval[];
  /**
   * Unique approvals required before `activate` succeeds. Absent when the
   * ceiling is not approval-gated (single-operator activation).
   */
  approvals_required?: number;
  created_at: string;
  updated_at: string;
}

export interface EngagementApproval {
  /** Approver user id (authenticated principal). */
  approver: string;
  approved_at: string;
}

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type FindingStatus =
  | "open"
  | "triaged"
  | "in_progress"
  | "resolved"
  | "false_positive"
  | "accepted"
  | "closed";

export interface Finding {
  id: string;
  tenant_id: string;
  asset_id: string;
  severity: Severity;
  status: FindingStatus;
  title: string;
  description: string;
  cvss?: number;
  first_seen: string;
  last_seen: string;
  cve_id?: string;
}

export interface Asset {
  id: string;
  tenant_id: string;
  engagement_id: string;
  kind: string;
  identifier: string;
  source: string;
  first_seen: string;
  last_seen: string;
}

export interface Page<T> {
  items: T[];
  offset: number;
  limit: number;
}

export interface Control {
  id: string;
  framework: string;
  title: string;
  family: string;
}

export interface FrameworkControls {
  framework: string;
  controls: Control[];
}

export interface TenantMe {
  id: string;
  name: string;
  slug?: string;
  status?: string;
  created_at?: string;
}

export const COMPLIANCE_FRAMEWORKS = [
  "iso27001",
  "soc2",
  "pci_dss",
  "hipaa",
  "nist_800_53",
  "cis_aws",
  "fedramp_moderate",
] as const;

export type ComplianceFramework = (typeof COMPLIANCE_FRAMEWORKS)[number];

/** One approver's sign-off on running a BAS technique in an engagement. */
export interface BasApproval {
  engagement_id: string;
  technique_id: string;
  approver_email: string;
  reason: string;
  recorded_at: string;
}

/** Distinct approvers a BAS technique needs before it may run. */
export const BAS_APPROVALS_REQUIRED = 2;

/** Group approvals by engagement and technique. */
export function groupBasApprovals(
  approvals: ReadonlyArray<BasApproval>,
): ReadonlyArray<ReadonlyArray<BasApproval>> {
  const groups = new Map<string, BasApproval[]>();
  for (const approval of approvals) {
    const key = `${approval.engagement_id}::${approval.technique_id}`;
    groups.set(key, [...(groups.get(key) ?? []), approval]);
  }
  return [...groups.values()];
}

/** One file of an evidence bundle. */
export interface EvidenceArtifact {
  id: string;
  control_id: string;
  object_key: string;
  sha256: string;
  size_bytes: number;
  collected_at: string;
}

/** Result of one evidence collection. */
export interface EvidenceRun {
  run_id: string;
  bundle_key: string;
  bundle_sha256: string;
  files: number;
  artifacts: EvidenceArtifact[];
}

/** A stored evidence bundle. */
export interface EvidenceBundle {
  run_id: string;
  bundle_key: string;
  bundle_sha256: string;
  started_at: string;
  finished_at: string | null;
}
