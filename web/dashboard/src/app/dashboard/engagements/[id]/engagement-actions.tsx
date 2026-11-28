"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Crosshair, ShieldCheck } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useToast } from "@/components/toast";
import type { EngagementStatus } from "@/lib/types";

/** Approval-ledger state for approval-gated (four-eyes) engagements. */
export interface ApprovalState {
  /** Unique approvals required before activation. */
  required: number;
  /** Unique approvals on file. */
  have: number;
  /** Caller holds `engagement:approve`. */
  canApprove: boolean;
  /** Caller already approved this engagement. */
  approvedByMe: boolean;
  /** Caller created this engagement (four-eyes: cannot self-approve). */
  isCreator: boolean;
}

interface Props {
  id: string;
  status: EngagementStatus;
  /** Caller holds `pentest:run` — controls the "Run pentest" shortcut. */
  canRunPentest?: boolean;
  /** Present only when the engagement's ceiling is approval-gated. */
  approval?: ApprovalState | undefined;
}

type ActionName = "activate" | "approve" | "pause" | "resume" | "abort" | "complete" | "clone";

interface ActionDef {
  label: string;
  action: ActionName;
  variant?: "default" | "destructive" | "outline";
  requireConfirm?: boolean;
  successMessage?: string;
}

/**
 * Operator actions per status, mirroring the sx-engagement FSM:
 *   Draft  -> Active (activate) | Aborted
 *   Active -> Paused | Completed | Aborted
 *   Paused -> Active (resume)   | Aborted
 * `activate` is offered for `draft` only — a paused engagement uses
 * `resume`. Activation of `active_exploit` / `red_team` engagements is
 * refused server-side until the dual-approval ledger is satisfied; that
 * error message is surfaced verbatim via the toast.
 *
 * `approve` is offered on approval-gated drafts to holders of
 * `engagement:approve` who are neither the creator nor an existing
 * approver. The server enforces the same four-eyes rules regardless (the
 * approver is always the authenticated principal), so this is UX only.
 */
function actionsFor(
  status: EngagementStatus,
  approval: ApprovalState | undefined,
): ReadonlyArray<ActionDef> {
  const result: ActionDef[] = [{ label: "Clone", action: "clone", variant: "outline" }];
  if (status === "draft") {
    result.unshift({ label: "Activate", action: "activate", requireConfirm: true });
    if (
      approval !== undefined &&
      approval.canApprove &&
      !approval.approvedByMe &&
      !approval.isCreator
    ) {
      result.unshift({
        label: "Approve",
        action: "approve",
        variant: "outline",
        requireConfirm: true,
        successMessage: "Approval recorded.",
      });
    }
  } else if (status === "active") {
    result.unshift({ label: "Pause", action: "pause", variant: "outline" });
    result.unshift({ label: "Complete", action: "complete" });
    result.unshift({ label: "Abort", action: "abort", variant: "destructive", requireConfirm: true });
  } else if (status === "paused") {
    result.unshift({ label: "Resume", action: "resume" });
    result.unshift({ label: "Abort", action: "abort", variant: "destructive", requireConfirm: true });
  }
  return result;
}

export function EngagementActions({ id, status, canRunPentest = false, approval }: Props) {
  const router = useRouter();
  const toast = useToast();
  const [running, setRunning] = React.useState<string | null>(null);

  async function run(action: ActionDef) {
    if (action.requireConfirm) {
      const ok = window.confirm(`${action.label} this engagement?`);
      if (!ok) return;
    }
    setRunning(action.action);
    try {
      const body = action.action === "abort" ? { reason: "operator action" } : {};
      const res = await fetch(`/api/engagements/${encodeURIComponent(id)}/${action.action}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!res.ok) {
        const parsed = (await res.json().catch(() => ({}))) as {
          error?: { message?: string };
        };
        toast.push({
          kind: "error",
          message: parsed.error?.message ?? `${action.label} failed (${res.status})`,
        });
        return;
      }
      toast.push({
        kind: "success",
        message: action.successMessage ?? `${action.label} succeeded.`,
      });
      router.refresh();
    } catch {
      toast.push({ kind: "error", message: "Network error — please retry." });
    } finally {
      setRunning(null);
    }
  }

  const actions = actionsFor(status, approval);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-sm">Actions</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        {approval !== undefined && status === "draft" ? (
          <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden />
            <span>
              <span className="font-medium text-foreground">
                {Math.min(approval.have, approval.required)} / {approval.required} approvals
              </span>{" "}
              required before activation.
            </span>
            {approval.isCreator ? (
              <span>You created this engagement, so another approver must sign off.</span>
            ) : approval.approvedByMe ? (
              <span>You have approved this engagement.</span>
            ) : !approval.canApprove ? (
              <span>Approving requires the engagement:approve permission.</span>
            ) : null}
          </div>
        ) : null}
        <div className="flex flex-wrap gap-2">
          {status === "active" && canRunPentest ? (
            <Button asChild size="sm" className="gap-1">
              <Link href={`/dashboard/pentest?engagement=${encodeURIComponent(id)}`}>
                <Crosshair className="h-3.5 w-3.5" aria-hidden />
                Run pentest
              </Link>
            </Button>
          ) : null}
          {actions.map((a) => (
            <Button
              key={a.action}
              variant={a.variant ?? "default"}
              size="sm"
              disabled={running !== null}
              onClick={() => run(a)}
            >
              {running === a.action ? `${a.label}…` : a.label}
            </Button>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}
