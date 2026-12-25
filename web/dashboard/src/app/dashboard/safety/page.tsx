"use client";

import * as React from "react";
import * as Dialog from "@radix-ui/react-dialog";
import { ShieldAlert } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useToast } from "@/components/toast";

interface KillSwitchState {
  tripped: boolean;
  reason: string | null;
  tripped_by: string | null;
  tripped_at: string | null;
  release_requested_by: string | null;
}

type TripState = "idle" | "submitting" | "success" | "error";

export default function SafetyPage() {
  const toast = useToast();
  const [open, setOpen] = React.useState(false);
  const [reason, setReason] = React.useState("");
  const [state, setState] = React.useState<TripState>("idle");
  const [errorMessage, setErrorMessage] = React.useState<string | null>(null);

  const [current, setCurrent] = React.useState<KillSwitchState | null>(null);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [releaseReason, setReleaseReason] = React.useState("");
  const [releaseError, setReleaseError] = React.useState<string | null>(null);
  const [releasing, setReleasing] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const res = await fetch("/api/safety", { cache: "no-store" });
      const parsed: { data?: KillSwitchState; error?: { message?: string } } = await res.json();
      if (!res.ok || parsed.data === undefined) {
        setLoadError(parsed.error?.message ?? `Status unavailable (${res.status})`);
        return;
      }
      setLoadError(null);
      setCurrent(parsed.data);
    } catch {
      setLoadError("Network error — status unavailable.");
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function release() {
    if (releaseReason.trim().length < 4) {
      setReleaseError("Reason must be at least 4 characters.");
      return;
    }
    setReleasing(true);
    setReleaseError(null);
    try {
      const res = await fetch("/api/safety", {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason: releaseReason.trim() }),
      });
      const parsed: { data?: KillSwitchState; error?: { message?: string } } = await res
        .json()
        .catch(() => ({}));
      if (!res.ok || parsed.data === undefined) {
        setReleaseError(parsed.error?.message ?? `Release failed (${res.status})`);
        return;
      }
      setCurrent(parsed.data);
      setReleaseReason("");
      if (!parsed.data.tripped) setState("idle");
      toast.push({
        kind: "success",
        message: parsed.data.tripped
          ? "Release requested. A second person must confirm."
          : "Kill switch released.",
      });
    } catch {
      setReleaseError("Network error — please retry.");
    } finally {
      setReleasing(false);
    }
  }

  async function trip() {
    if (reason.trim().length < 4) {
      setErrorMessage("Reason must be at least 4 characters.");
      return;
    }
    setState("submitting");
    setErrorMessage(null);
    try {
      const res = await fetch("/api/safety/trip", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason: reason.trim() }),
      });
      const parsed: { error?: { message?: string } } = await res.json().catch(() => ({}));
      if (!res.ok) {
        const message = parsed.error?.message ?? `Trip failed (${res.status})`;
        setState("error");
        setErrorMessage(message);
        toast.push({ kind: "error", message });
        return;
      }
      setState("success");
      setOpen(false);
      setReason("");
      toast.push({ kind: "success", message: "Kill switch tripped." });
      void load();
    } catch {
      const message = "Network error — please retry.";
      setState("error");
      setErrorMessage(message);
      toast.push({ kind: "error", message });
    }
  }

  return (
    <div className="max-w-xl space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-critical" aria-hidden />
            Emergency kill switch
          </CardTitle>
          <CardDescription>
            Stops every scan and simulation of your organisation, including running ones, until
            two people release it. Audit-logged; requires a reason.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {loadError !== null ? (
            <p role="alert" className="text-xs text-critical">
              {loadError}
            </p>
          ) : current === null ? (
            <p className="text-xs text-muted-foreground">Loading status…</p>
          ) : current.tripped ? (
            <div className="space-y-3 rounded-sx border border-critical/40 p-3 text-xs">
              <p className="font-semibold text-critical">Tripped — scans are stopped</p>
              <p className="text-muted-foreground">
                {current.reason}
                {current.tripped_at !== null
                  ? ` · ${new Date(current.tripped_at).toLocaleString()}`
                  : ""}
              </p>
              <p>
                {current.release_requested_by === null
                  ? "Releasing takes two people: one asks, another confirms."
                  : "Release requested. A second person must confirm it."}
              </p>
              <div className="space-y-1.5">
                <Label htmlFor="release-reason">Why it is safe to resume</Label>
                <Input
                  id="release-reason"
                  value={releaseReason}
                  onChange={(event) => setReleaseReason(event.currentTarget.value)}
                />
                {releaseError !== null ? (
                  <p role="alert" className="text-critical">
                    {releaseError}
                  </p>
                ) : null}
              </div>
              <Button variant="outline" onClick={release} disabled={releasing}>
                {current.release_requested_by === null ? "Request release" : "Confirm release"}
              </Button>
            </div>
          ) : (
            <p className="text-xs text-muted-foreground">Not tripped — scans may run.</p>
          )}
          <Dialog.Root open={open} onOpenChange={setOpen}>
            <Dialog.Trigger asChild>
              <Button variant="destructive" size="lg" className="w-full">
                Trip Kill Switch
              </Button>
            </Dialog.Trigger>
            <Dialog.Portal>
              <Dialog.Overlay className="fixed inset-0 z-40 bg-black/60 backdrop-blur-sm" />
              <Dialog.Content
                className="fixed left-1/2 top-1/2 z-50 w-full max-w-md -translate-x-1/2 -translate-y-1/2 rounded-sx border border-border bg-card p-6 shadow-xl"
                aria-describedby="kill-switch-desc"
              >
                <Dialog.Title className="text-base font-semibold text-critical">
                  Confirm kill switch
                </Dialog.Title>
                <Dialog.Description id="kill-switch-desc" className="mt-1 text-xs text-muted-foreground">
                  This stops every active engagement immediately. Type a reason below.
                </Dialog.Description>
                <div className="mt-4 space-y-1.5">
                  <Label htmlFor="reason">Reason</Label>
                  <Input
                    id="reason"
                    value={reason}
                    onChange={(event) => setReason(event.currentTarget.value)}
                    placeholder="e.g. incident-23, customer escalation"
                    autoFocus
                  />
                  {errorMessage !== null ? (
                    <p role="alert" className="text-xs text-critical">
                      {errorMessage}
                    </p>
                  ) : null}
                </div>
                <div className="mt-6 flex justify-end gap-2">
                  <Dialog.Close asChild>
                    <Button variant="outline">Cancel</Button>
                  </Dialog.Close>
                  <Button variant="destructive" onClick={trip} disabled={state === "submitting"}>
                    {state === "submitting" ? "Tripping…" : "Confirm trip"}
                  </Button>
                </div>
              </Dialog.Content>
            </Dialog.Portal>
          </Dialog.Root>
          {state === "success" ? (
            <p className="mt-3 text-xs text-success">Kill switch tripped successfully.</p>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}
