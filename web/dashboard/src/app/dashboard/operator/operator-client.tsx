"use client";

import * as React from "react";
import Link from "next/link";
import { Bot } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

type BadgeVariant = "critical" | "high" | "medium" | "low" | "info";

interface Verdict {
  status: "met" | "not_met" | "not_checked";
  reason: string;
  evidence: string[];
}

interface Expectation {
  text: string;
  suggested: boolean;
  interpretation: string;
  verdict?: Verdict;
}

interface Step {
  kind: "web" | "host" | "code" | "injection" | "api";
  target: string;
  status: "pending" | "running" | "completed" | "denied" | "failed" | "stopped";
  reason?: string;
  finding_count: number;
  duration_ms?: number;
}

export interface Mission {
  id: string;
  engagement_name: string;
  goal: string;
  status: "planned" | "running" | "concluding" | "completed" | "stopped" | "interrupted";
  outcome?: "met" | "not_met" | "incomplete";
  expectations: Expectation[];
  steps: Step[];
  skipped_targets: { target: string; reason: string }[];
  notes: string[];
  planned_by: string;
  unexpected?: string[];
  conclusion?: string;
  advice?: string;
  advised_by?: string;
  timing: {
    plan_ms: number;
    test_ms?: number;
    advice_ms?: number;
    manual_estimate_minutes?: number;
  };
  created_at: string;
}

interface Envelope {
  data?: Mission;
  error?: { message?: string };
}

const POLL_MS = 2000;

const VERDICT: Record<Verdict["status"], { label: string; variant: BadgeVariant }> = {
  met: { label: "Met", variant: "low" },
  not_met: { label: "Not met", variant: "critical" },
  not_checked: { label: "Not checked", variant: "medium" },
};

const OUTCOME: Record<NonNullable<Mission["outcome"]>, { label: string; variant: BadgeVariant }> = {
  met: { label: "All expectations met", variant: "low" },
  not_met: { label: "Expectations not met", variant: "critical" },
  incomplete: { label: "Not everything could be checked", variant: "medium" },
};

const KIND: Record<Step["kind"], string> = {
  web: "Website",
  host: "Open ports",
  code: "Source code",
  injection: "Injection (SQLi/XSS)",
  api: "API-DAST",
};

const isLive = (m: Mission | null): boolean =>
  m !== null && (m.status === "running" || m.status === "concluding");

function duration(ms: number): string {
  if (ms < 1000) return `${ms.toString()} ms`;
  const seconds = ms / 1000;
  if (seconds < 60) return `${seconds.toFixed(1)} s`;
  return `${Math.floor(seconds / 60).toString()} min ${Math.floor(seconds % 60).toString()} s`;
}

/** The user's own figure against measured time; no figure, no comparison. */
function comparison(t: Mission["timing"]): string | null {
  if (t.manual_estimate_minutes === undefined || t.test_ms === undefined) return null;
  const total = t.plan_ms + t.test_ms + (t.advice_ms ?? 0);
  const manual = t.manual_estimate_minutes * 60_000;
  const by = `Your estimate by hand: ${t.manual_estimate_minutes.toString()} min. Operator: ${duration(total)}`;
  if (total >= manual) return `${by}, which is not faster.`;
  const ratio = manual / Math.max(total, 1);
  return `${by}, about ${ratio >= 10 ? Math.round(ratio).toString() : ratio.toFixed(1)} times faster.`;
}

async function send(url: string, body?: unknown): Promise<Mission> {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body ?? {}),
  });
  const json = (await res.json()) as Envelope;
  if (!res.ok || json.data === undefined) {
    throw new Error(json.error?.message ?? "The request failed");
  }
  return json.data;
}

const AREA =
  "flex min-h-[72px] w-full rounded-md border border-input bg-background px-3 py-2 text-sm";

export function OperatorClient({
  initialMissions,
  loadFailed,
  engagements,
  canRun,
}: {
  initialMissions: Mission[];
  loadFailed: boolean;
  engagements: { id: string; name: string; status: string }[];
  canRun: boolean;
}): React.JSX.Element {
  const [missions, setMissions] = React.useState(initialMissions);
  const [openId, setOpenId] = React.useState<string | null>(initialMissions[0]?.id ?? null);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(
    loadFailed ? "Earlier missions could not be loaded." : null,
  );
  const open = missions.find((m) => m.id === openId) ?? null;

  const show = React.useCallback((m: Mission) => {
    setMissions((prev) =>
      prev.some((p) => p.id === m.id) ? prev.map((p) => (p.id === m.id ? m : p)) : [m, ...prev],
    );
    setOpenId(m.id);
  }, []);

  const act = async (url: string, body?: unknown): Promise<void> => {
    setBusy(true);
    setError(null);
    try {
      show(await send(url, body));
    } catch (err) {
      setError(err instanceof Error ? err.message : "The request failed");
    } finally {
      setBusy(false);
    }
  };

  const live = isLive(open);
  React.useEffect(() => {
    if (!live || openId === null) return;
    const timer = setInterval(() => {
      void fetch(`/api/operator/missions/${encodeURIComponent(openId)}`)
        .then(async (res) => (res.ok ? ((await res.json()) as Envelope) : {}))
        .then(({ data }: Envelope) => {
          if (data !== undefined) {
            setMissions((prev) => prev.map((p) => (p.id === data.id ? data : p)));
          }
        })
        .catch(() => undefined); // the next tick tries again
    }, POLL_MS);
    return () => {
      clearInterval(timer);
    };
  }, [live, openId]);

  const plan = (evt: React.FormEvent<HTMLFormElement>): void => {
    evt.preventDefault();
    const form = new FormData(evt.currentTarget);
    const text = (name: string): string => {
      const value = form.get(name);
      return typeof value === "string" ? value.trim() : "";
    };
    const minutes = Number.parseInt(text("manual"), 10);
    // Optional API-DAST: a Postman v2.1 collection is replayed against the API.
    const apiRaw = text("api_collection");
    let apiBody: Record<string, unknown> = {};
    if (apiRaw !== "") {
      let parsed: unknown;
      try {
        parsed = JSON.parse(apiRaw);
      } catch {
        setError("API collection is not valid JSON — paste a Postman v2.1 export.");
        return;
      }
      const bearer = text("api_bearer");
      const idor = text("api_idor_ids")
        .split(",")
        .map((s) => s.trim())
        .filter((s) => s.length > 0);
      apiBody = {
        api_collection: parsed,
        ...(bearer !== "" ? { api_bearer: bearer } : {}),
        ...(idor.length > 0 ? { api_idor_ids: idor } : {}),
      };
    }
    void act("/api/operator/missions", {
      engagement_id: text("engagement"),
      goal: text("goal"),
      expectations: text("expectations")
        .split("\n")
        .map((l) => l.trim())
        .filter((l) => l.length > 0),
      ...(text("code") !== "" ? { code_path: text("code") } : {}),
      ...(Number.isFinite(minutes) ? { manual_estimate_minutes: minutes } : {}),
      ...apiBody,
    });
  };

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Bot className="h-4 w-4 text-accent" aria-hidden />
            AI Operator
          </CardTitle>
          <CardDescription>
            Say what you want to know and what result you expect. The operator plans the tests, runs
            them after you approve, and checks each expectation against the evidence.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {!canRun ? (
            <p className="text-xs text-muted-foreground">
              You can read missions. Planning and starting one needs <code>pentest:run</code>,{" "}
              <code>copilot:use</code> and <code>engagement:read</code>.
            </p>
          ) : engagements.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No engagement to test under yet.{" "}
              <Link className="text-accent underline" href="/dashboard/engagements">
                Create one
              </Link>{" "}
              with the websites or addresses you may test.
            </p>
          ) : (
            <form className="space-y-4" onSubmit={plan} data-testid="operator-form">
              <div className="space-y-1">
                <Label htmlFor="engagement">Engagement</Label>
                <select
                  id="engagement"
                  name="engagement"
                  required
                  className="h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                >
                  {engagements.map((e) => (
                    <option key={e.id} value={e.id}>
                      {e.status === "active" ? e.name : `${e.name} (${e.status})`}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="goal">Goal</Label>
                <textarea
                  id="goal"
                  name="goal"
                  required
                  maxLength={1000}
                  className={AREA}
                  placeholder="Is the new shop site ready to go live?"
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="expectations">Expected results, one per line (optional)</Label>
                <textarea
                  id="expectations"
                  name="expectations"
                  className={AREA}
                  placeholder={"No high or critical findings\nSecurity headers are present"}
                />
                <p className="text-xs text-muted-foreground">
                  Leave empty and the operator suggests some for you to review.
                </p>
              </div>
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1">
                  <Label htmlFor="code">Source code folder (optional)</Label>
                  <Input id="code" name="code" placeholder="shop/api" />
                </div>
                <div className="space-y-1">
                  <Label htmlFor="manual">Minutes this takes you by hand (optional)</Label>
                  <Input id="manual" name="manual" type="number" min={1} max={100000} />
                </div>
              </div>
              <div className="space-y-3 rounded-md border border-border p-3">
                <div className="space-y-1">
                  <Label htmlFor="api_collection">API-DAST — Postman collection (optional)</Label>
                  <textarea
                    id="api_collection"
                    name="api_collection"
                    className={AREA}
                    placeholder={'Paste a Postman v2.1 export to replay the API for auth/IDOR/CORS flaws.\n{ "info": { ... }, "item": [ ... ] }'}
                  />
                  <p className="text-xs text-muted-foreground">
                    Stored apart from the mission and never echoed back.
                  </p>
                </div>
                <div className="grid gap-4 sm:grid-cols-2">
                  <div className="space-y-1">
                    <Label htmlFor="api_bearer">Bearer token (optional)</Label>
                    <Input id="api_bearer" name="api_bearer" placeholder="test token for the API" />
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="api_idor_ids">IDOR probe ids (optional)</Label>
                    <Input id="api_idor_ids" name="api_idor_ids" placeholder="123, 999" />
                  </div>
                </div>
              </div>
              <Button type="submit" disabled={busy}>
                {busy ? "Working…" : "Make a plan"}
              </Button>
            </form>
          )}
          {error !== null ? (
            <p className="mt-3 text-sm text-[var(--sev-critical,#dc2626)]" role="alert">
              {error}
            </p>
          ) : null}
        </CardContent>
      </Card>

      {open !== null ? (
        <MissionCard
          mission={open}
          canRun={canRun}
          busy={busy}
          onAction={(action) =>
            void act(`/api/operator/missions/${encodeURIComponent(open.id)}/${action}`)
          }
        />
      ) : null}

      {missions.length > 1 ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">Missions</CardTitle>
          </CardHeader>
          <CardContent className="space-y-1">
            {missions.map((m) => (
              <button
                key={m.id}
                type="button"
                aria-current={m.id === openId}
                onClick={() => {
                  setOpenId(m.id);
                }}
                className="flex w-full items-center justify-between gap-3 rounded-md px-2 py-1.5 text-left text-sm hover:bg-muted aria-[current=true]:bg-muted"
              >
                <span className="truncate">{m.goal}</span>
                <span className="shrink-0 text-xs text-muted-foreground">
                  {m.outcome !== undefined ? OUTCOME[m.outcome].label : m.status}
                </span>
              </button>
            ))}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}

function MissionCard({
  mission: m,
  canRun,
  busy,
  onAction,
}: {
  mission: Mission;
  canRun: boolean;
  busy: boolean;
  onAction: (action: "start" | "stop") => void;
}): React.JSX.Element {
  const compared = comparison(m.timing);
  return (
    <Card data-testid="mission">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          {m.goal}
          {m.outcome !== undefined ? (
            <Badge variant={OUTCOME[m.outcome].variant}>{OUTCOME[m.outcome].label}</Badge>
          ) : (
            <Badge variant="info">{m.status}</Badge>
          )}
        </CardTitle>
        <CardDescription>
          {m.engagement_name}. Planned by {m.planned_by === "rules" ? "keyword rules" : m.planned_by}{" "}
          in {duration(m.timing.plan_ms)}
          {m.timing.test_ms !== undefined ? `, tested in ${duration(m.timing.test_ms)}` : ""}.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5 text-sm">
        {m.notes.length > 0 ? (
          <ul className="list-disc space-y-1 pl-5" data-testid="mission-notes">
            {m.notes.map((n) => (
              <li key={n}>{n}</li>
            ))}
          </ul>
        ) : null}

        {m.conclusion !== undefined ? (
          <p className="font-medium" data-testid="mission-conclusion">
            {m.conclusion}
          </p>
        ) : null}
        {compared !== null ? <p data-testid="mission-comparison">{compared}</p> : null}

        <section className="space-y-2">
          <h3 className="font-medium">Expected results</h3>
          <ul className="space-y-3">
            {m.expectations.map((e, i) => (
              <li key={`${i.toString()}-${e.text}`} className="space-y-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span>{e.text}</span>
                  {e.verdict !== undefined ? (
                    <Badge variant={VERDICT[e.verdict.status].variant}>
                      {VERDICT[e.verdict.status].label}
                    </Badge>
                  ) : e.suggested ? (
                    <Badge variant="info">Suggested</Badge>
                  ) : null}
                </div>
                {e.interpretation !== e.text ? (
                  <p className="text-xs text-muted-foreground">Check: {e.interpretation}</p>
                ) : null}
                {e.verdict !== undefined ? (
                  <p className="text-xs">{e.verdict.reason}</p>
                ) : null}
                {e.verdict !== undefined && e.verdict.evidence.length > 0 ? (
                  <ul className="list-disc pl-5 text-xs">
                    {e.verdict.evidence.map((line, n) => (
                      <li key={`${n.toString()}-${line}`} className="break-all">
                        {line}
                      </li>
                    ))}
                  </ul>
                ) : null}
              </li>
            ))}
          </ul>
        </section>

        {m.unexpected !== undefined && m.unexpected.length > 0 ? (
          <section className="space-y-1" data-testid="mission-unexpected">
            <h3 className="font-medium">Also found, outside your expectations</h3>
            <ul className="list-disc pl-5 text-xs">
              {m.unexpected.map((line) => (
                <li key={line} className="break-all">
                  {line}
                </li>
              ))}
            </ul>
          </section>
        ) : null}

        {m.status === "concluding" ? (
          <p className="text-xs text-muted-foreground">Writing advice on how to fix this.</p>
        ) : null}
        {m.advice !== undefined ? (
          <section className="space-y-1" data-testid="mission-advice">
            <h3 className="font-medium">How to fix it</h3>
            <p className="whitespace-pre-wrap">{m.advice}</p>
            <p className="text-xs text-muted-foreground">
              Written by {m.advised_by ?? "the AI model"}. Check it before you apply it.
            </p>
          </section>
        ) : null}

        <section className="space-y-2">
          <h3 className="font-medium">Tests</h3>
          <ul className="space-y-1">
            {m.steps.map((s) => (
              <li
                key={`${s.kind}-${s.target}`}
                className="flex flex-wrap justify-between gap-x-3"
                data-testid="mission-step"
              >
                <span className="break-all">
                  {KIND[s.kind]}: {s.target}
                </span>
                <span className="text-xs text-muted-foreground">
                  {s.status}
                  {s.status === "completed" ? `, ${s.finding_count.toString()} finding${s.finding_count === 1 ? "" : "s"}` : ""}
                  {s.duration_ms !== undefined ? `, ${duration(s.duration_ms)}` : ""}
                  {s.reason !== undefined ? `. ${s.reason}` : ""}
                </span>
              </li>
            ))}
          </ul>
          {m.skipped_targets.length > 0 ? (
            <details className="text-xs text-muted-foreground">
              <summary>Left out ({m.skipped_targets.length})</summary>
              <ul className="list-disc pl-5">
                {m.skipped_targets.map((t) => (
                  <li key={t.target}>
                    {t.target}: {t.reason}
                  </li>
                ))}
              </ul>
            </details>
          ) : null}
        </section>

        {canRun && m.status === "planned" ? (
          <div className="space-y-1">
            <Button
              disabled={busy}
              onClick={() => {
                onAction("start");
              }}
            >
              Start testing
            </Button>
            <p className="text-xs text-muted-foreground">
              Nothing has been tested yet. Starting sends requests to the targets above. If a check
              does not say what you meant, reword it and make a new plan.
            </p>
          </div>
        ) : null}
        {canRun && m.status === "running" ? (
          <Button
            variant="outline"
            disabled={busy}
            onClick={() => {
              onAction("stop");
            }}
          >
            Stop
          </Button>
        ) : null}
        {m.steps.some((s) => s.finding_count > 0) && !isLive(m) ? (
          <Link className="text-accent underline" href="/dashboard/findings">
            Open findings
          </Link>
        ) : null}
      </CardContent>
    </Card>
  );
}
