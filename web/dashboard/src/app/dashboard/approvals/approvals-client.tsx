"use client";

import * as React from "react";
import { ShieldCheck, Check } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useToast } from "@/components/toast";
import {
  BAS_APPROVALS_REQUIRED,
  groupBasApprovals,
  type BasApproval,
  type Engagement,
} from "@/lib/types";

/**
 * Two-person approvals for BAS runs, stored in sx-api. The signed-in user is
 * always the approver; a run is allowed once two different people approved.
 */

interface Props {
  engagements: ReadonlyArray<Engagement>;
  initialApprovals: ReadonlyArray<BasApproval>;
  loadError: string | null;
}

interface Envelope<T> {
  data?: T;
  error?: { message?: string };
}

export function ApprovalsClient({ engagements, initialApprovals, loadError }: Props) {
  const toast = useToast();
  const [engagementId, setEngagementId] = React.useState<string>("");
  const [techniqueId, setTechniqueId] = React.useState<string>("");
  const [reason, setReason] = React.useState<string>("");
  const [approvals, setApprovals] = React.useState(initialApprovals);
  const [submitting, setSubmitting] = React.useState(false);

  async function recordApproval(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    try {
      const res = await fetch("/api/bas/approvals", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          engagement_id: engagementId,
          technique_id: techniqueId.trim(),
          reason: reason.trim(),
        }),
      });
      const parsed: Envelope<BasApproval> = await res.json().catch(() => ({}));
      if (!res.ok) {
        toast.push({
          kind: "error",
          message: parsed.error?.message ?? `Approval failed (${res.status})`,
        });
        return;
      }
      setReason("");
      toast.push({ kind: "success", message: "Approval recorded." });
      const list = await fetch("/api/bas/approvals");
      const refreshed: Envelope<{ items: BasApproval[] }> = await list.json();
      setApprovals(refreshed.data?.items ?? approvals);
    } catch {
      toast.push({ kind: "error", message: "Network error — please retry." });
    } finally {
      setSubmitting(false);
    }
  }

  const engagementName = React.useCallback(
    (id: string): string => {
      const match = engagements.find((e) => e.id === id);
      return match?.name ?? id;
    },
    [engagements],
  );

  const groups = React.useMemo(() => groupBasApprovals(approvals), [approvals]);

  return (
    <div className="space-y-4">
      <div
        role="alert"
        className="rounded-sx border border-medium/40 bg-medium/10 px-3 py-2 text-xs text-medium"
      >
        Two-person rule: an interactive BAS run needs approvals from two different
        people. You approve as the account you are signed in with.
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-accent" aria-hidden />
            BAS Approvals
          </CardTitle>
          <CardDescription>
            Approve running one technique in one engagement.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {loadError !== null ? (
            <div
              role="alert"
              className="mb-4 rounded-sx border border-critical/40 bg-critical/10 px-3 py-2 text-xs text-critical"
            >
              API unavailable — {loadError}
            </div>
          ) : null}
          <form onSubmit={recordApproval} className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="approval-engagement">Engagement</Label>
              <select
                id="approval-engagement"
                value={engagementId}
                onChange={(event) => setEngagementId(event.currentTarget.value)}
                required
                className="h-9 w-full rounded-sx border border-border bg-transparent px-2 text-sm text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
              >
                <option value="" className="bg-card text-foreground">
                  — select engagement —
                </option>
                {engagements.map((e) => (
                  <option key={e.id} value={e.id} className="bg-card text-foreground">
                    {e.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="approval-technique">Technique ID</Label>
              <Input
                id="approval-technique"
                value={techniqueId}
                onChange={(event) => setTechniqueId(event.currentTarget.value)}
                placeholder="T1003"
                required
              />
            </div>
            <div className="space-y-1.5 md:col-span-2">
              <Label htmlFor="approval-reason">Reason</Label>
              <textarea
                id="approval-reason"
                value={reason}
                onChange={(event) => setReason(event.currentTarget.value)}
                placeholder="Why this run is authorized…"
                rows={3}
                required
                className="flex w-full rounded-sx border border-border bg-transparent px-3 py-2 text-sm text-foreground shadow-sm placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
              />
            </div>
            <div className="md:col-span-2 flex justify-end">
              <Button type="submit" disabled={submitting}>
                {submitting ? "Recording…" : "Record approval"}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Recorded approvals</CardTitle>
          <CardDescription>Kept by the platform for the whole tenant.</CardDescription>
        </CardHeader>
        <CardContent>
          {groups.length === 0 ? (
            <div className="py-8 text-center text-xs text-muted-foreground">
              No approvals recorded yet.
            </div>
          ) : (
            <ul className="space-y-3">
              {groups.map((group) => {
                const first = group[0];
                if (first === undefined) {
                  return null;
                }
                const count = group.length;
                const satisfied = count >= BAS_APPROVALS_REQUIRED;
                return (
                  <li
                    key={`${first.engagement_id}::${first.technique_id}`}
                    className="rounded-sx border border-border bg-card/40 p-3"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="space-y-0.5">
                        <div className="text-sm font-medium text-foreground">
                          {engagementName(first.engagement_id)}
                          <span className="ml-2 text-xs text-muted-foreground">
                            technique{" "}
                            <span className="font-mono">{first.technique_id}</span>
                          </span>
                        </div>
                        <div className="text-xs text-muted-foreground">
                          {count} / {BAS_APPROVALS_REQUIRED} approvers
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        {satisfied ? (
                          <Badge variant="success" className="gap-1">
                            <Check className="h-3 w-3" aria-hidden />
                            authorized
                          </Badge>
                        ) : (
                          <Badge variant="medium">awaiting</Badge>
                        )}
                      </div>
                    </div>
                    <ul className="mt-2 space-y-1">
                      {group.map((approval) => (
                        <li
                          key={`${approval.approver_email}:${approval.recorded_at}`}
                          className="flex items-start justify-between gap-3 text-xs text-muted-foreground"
                        >
                          <div className="space-y-0.5">
                            <div className="font-mono text-foreground">
                              {approval.approver_email}
                            </div>
                            <div>{approval.reason}</div>
                          </div>
                          <time className="font-mono">
                            {approval.recorded_at.slice(0, 16).replace("T", " ")}
                          </time>
                        </li>
                      ))}
                    </ul>
                  </li>
                );
              })}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
