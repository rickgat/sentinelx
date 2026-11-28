/**
 * Engagement scan-intensity ceiling — mirrors the sx-api
 * `EngagementIntensityView` / sx-engagement `ScanIntensity` wire names.
 *
 * Ordered least → most aggressive. The backend defaults to
 * `safe_interactive` when the field is omitted; `active_exploit` and
 * `red_team` are accepted at create time but the engagement cannot be
 * activated until the dual-approval ledger is satisfied server-side.
 */

export const ENGAGEMENT_INTENSITIES = [
  "theoretical",
  "passive_validation",
  "safe_interactive",
  "active_exploit",
  "red_team",
] as const;

export type EngagementIntensity = (typeof ENGAGEMENT_INTENSITIES)[number];

export const DEFAULT_ENGAGEMENT_INTENSITY: EngagementIntensity = "safe_interactive";

export interface IntensityOption {
  value: EngagementIntensity;
  label: string;
  description: string;
  /** Whether the backend dual-approval gate applies before activation. */
  requiresApproval: boolean;
}

export const INTENSITY_OPTIONS: ReadonlyArray<IntensityOption> = [
  {
    value: "theoretical",
    label: "Theoretical",
    description: "Reasoning over existing data only — no network traffic to targets.",
    requiresApproval: false,
  },
  {
    value: "passive_validation",
    label: "Passive validation",
    description: "DNS, WHOIS and certificate-transparency lookups — no probing.",
    requiresApproval: false,
  },
  {
    value: "safe_interactive",
    label: "Safe interactive",
    description: "Low-rate, non-mutating probes. Enables the enumeration phase.",
    requiresApproval: false,
  },
  {
    value: "active_exploit",
    label: "Active exploit",
    description: "In-scope exploit attempts. Requires dual approval before activation.",
    requiresApproval: true,
  },
  {
    value: "red_team",
    label: "Red team",
    description: "Chained exploitation and lateral movement. Requires dual approval before activation.",
    requiresApproval: true,
  },
];

export function isEngagementIntensity(value: unknown): value is EngagementIntensity {
  return (
    typeof value === "string" &&
    (ENGAGEMENT_INTENSITIES as ReadonlyArray<string>).includes(value)
  );
}

export function intensityOption(value: EngagementIntensity): IntensityOption | undefined {
  return INTENSITY_OPTIONS.find((o) => o.value === value);
}
