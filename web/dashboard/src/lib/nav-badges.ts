import { apiGet } from "@/lib/api-client";
import { BAS_APPROVALS_REQUIRED, groupBasApprovals, type BasApproval } from "@/lib/types";

/**
 * Counts surfaced as pill badges on sidebar items.
 *
 * `undefined` → API failed for that section; render no badge (silent
 * degradation is intentional so a dead endpoint doesn't scream at the
 * operator every route change).
 * `0` → API succeeded, nothing to attend to; also renders no badge.
 * `> 0` → render pill with tone.
 */
export interface NavBadges {
  findingsOpen?: number | undefined;
  findingsCritical?: number | undefined;
  socAlertsOpen?: number | undefined;
  approvalsPending?: number | undefined;
  copilotApprovalsPending?: number | undefined;
}

interface AlertLike {
  status?: string;
}

/** Findings still to be worked on. */
const OPEN_FINDINGS = "/v1/findings?limit=200&status=open,triaged";

async function safeCount(
  token: string,
  path: string,
  count: (items: ReadonlyArray<never>) => number = (items) => items.length,
): Promise<number | undefined> {
  try {
    const page = await apiGet<{ items: ReadonlyArray<never> }>(path, token);
    return count(page.items);
  } catch {
    return undefined;
  }
}

/** Techniques someone approved that still wait for a second approver. */
function awaitingApprover(approvals: ReadonlyArray<BasApproval>): number {
  return groupBasApprovals(approvals).filter((g) => g.length < BAS_APPROVALS_REQUIRED).length;
}

/** Counts stop at 200, the API's page size. */
export async function getNavBadges(token: string): Promise<NavBadges> {
  const [
    findingsOpen,
    findingsCritical,
    socAlertsOpen,
    approvalsPending,
    copilotApprovalsPending,
  ] = await Promise.all([
    safeCount(token, OPEN_FINDINGS),
    safeCount(token, `${OPEN_FINDINGS}&severity=critical`),
    safeCount(
      token,
      "/v1/soc/alerts",
      (alerts: ReadonlyArray<AlertLike>) =>
        alerts.filter((a) => a.status !== "closed" && a.status !== "resolved").length,
    ),
    safeCount(token, "/v1/bas/approvals", awaitingApprover),
    // Lists pending proposals only.
    safeCount(token, "/v1/copilot/approvals"),
  ]);
  return {
    findingsOpen,
    findingsCritical,
    socAlertsOpen,
    approvalsPending,
    copilotApprovalsPending,
  };
}
