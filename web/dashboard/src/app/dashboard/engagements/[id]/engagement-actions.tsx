"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Crosshair } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useToast } from "@/components/toast";
import type { EngagementStatus } from "@/lib/types";

interface Props {
  id: string;
  status: EngagementStatus;
  /** Caller holds `pentest:run` — controls the "Run pentest" shortcut. */
  canRunPentest?: boolean;
}

interface ActionDef {
  label: string;
  action: "activate" | "pause" | "resume" | "abort" | "complete" | "clone";
  variant?: "default" | "destructive" | "outline";
  requireConfirm?: boolean;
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
 */
function actionsFor(status: EngagementStatus): ReadonlyArray<ActionDef> {
  const result: ActionDef[] = [{ label: "Clone", action: "clone", variant: "outline" }];
  if (status === "draft") {
    result.unshift({ label: "Activate", action: "activate", requireConfirm: true });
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

export function EngagementActions({ id, status, canRunPentest = false }: Props) {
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
      toast.push({ kind: "success", message: `${action.label} succeeded.` });
      router.refresh();
    } catch {
      toast.push({ kind: "error", message: "Network error — please retry." });
    } finally {
      setRunning(null);
    }
  }

  const actions = actionsFor(status);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-sm">Actions</CardTitle>
      </CardHeader>
      <CardContent>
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
