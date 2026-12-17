"use client";

import * as React from "react";
import Link from "next/link";
import {
  AlertTriangle,
  ArrowRight,
  Bot,
  Download,
  ExternalLink,
  Eye,
  FileText,
  FlaskConical,
  Loader2,
  Printer,
  Radar,
  ShieldCheck,
  Swords,
  TrendingUp,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { cn } from "@/lib/utils";

/* ------------------------------------------------------------------ */
/* Wire types — mirror crates/sx-threat-landscape (model + exposure).  */
/* ------------------------------------------------------------------ */

type CaseSeverity = "medium" | "high" | "critical";
type Trend = "rising" | "steady" | "emerging";
type CsfFunction = "govern" | "identify" | "protect" | "detect" | "respond" | "recover";
type Priority = "p0" | "p1" | "p2";
type Coverage = "native" | "partial" | "external";
type ExposureLevel = "not_observed" | "low" | "medium" | "high" | "critical";
type EvidenceKind = "cve" | "technique" | "cwe" | "keyword";

interface PublicReference {
  year: number;
  name: string;
  detail: string;
}

interface AttackStage {
  order: number;
  phase: string;
  techniques: string[];
  attacker_action: string;
  ai_role?: string;
  detection_signals: string[];
}

interface Defense {
  id: string;
  title: string;
  description: string;
  csf_function: CsfFunction;
  priority: Priority;
  breaks_stages: number[];
  sentinelx: {
    coverage: Coverage;
    module: string;
    route?: string;
    api?: string;
    note?: string;
  };
}

type ReproMethod =
  | "scan"
  | "pentest"
  | "dast"
  | "bas"
  | "ai_audit"
  | "hunt"
  | "graph"
  | "tabletop";
type ReproSafety = "safe_simulation" | "authorized_test" | "tabletop";

interface ReproductionStep {
  method: ReproMethod;
  title: string;
  objective: string;
  steps: string[];
  expected_result: string;
  safety: ReproSafety;
  module: string;
  route?: string;
  api?: string;
}

export interface ThreatCase {
  id: string;
  title: string;
  category: string;
  severity: CaseSeverity;
  trend: Trend;
  summary: string;
  ai_acceleration: string;
  attacker_objective: string;
  targets: string[];
  public_references: PublicReference[];
  attack_chain: AttackStage[];
  defenses: Defense[];
  reproduction: ReproductionStep[];
}

/* ---- CISO recap report (GET /v1/threat-landscape/cases/{id}/report) ---- */

interface Directive {
  order: number;
  priority: Priority;
  action: string;
  detail: string;
  owner: string;
  csf_function: CsfFunction;
  suggested_sla: string;
  breaks_stages: number[];
  coverage: Coverage;
  sentinelx_module: string;
  sentinelx_route?: string | null;
  sentinelx_api?: string | null;
  rationale: string;
}

interface CaseReport {
  case_id: string;
  title: string;
  category: string;
  severity: CaseSeverity;
  trend: Trend;
  executive_summary: string;
  bottom_line: string;
  summary: string;
  ai_acceleration: string;
  attacker_objective: string;
  exposure: CaseExposure;
  directives: Directive[];
  reproduction: ReproductionStep[];
  findings_scanned: number;
  truncated: boolean;
  generated_at: string;
}

export interface ThreatCatalog {
  version: string;
  as_of: string;
  coverage_note: string;
  cases: ThreatCase[];
}

interface FindingMatch {
  finding_id: string;
  title: string;
  severity: string;
  status: string;
  kev: boolean;
  evidence: { kind: EvidenceKind; value: string }[];
  points: number;
}

interface CaseExposure {
  case_id: string;
  title: string;
  case_severity: CaseSeverity;
  score: number;
  level: ExposureLevel;
  matched_findings_total: number;
  kev_matches: number;
  matches: FindingMatch[];
}

export interface ExposureReport {
  catalog_version: string;
  findings_considered: number;
  findings_matched: number;
  findings_scanned: number;
  truncated: boolean;
  generated_at: string;
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    not_observed: number;
  };
  cases: CaseExposure[];
}

/* ------------------------------------------------------------------ */
/* Presentation helpers                                                */
/* ------------------------------------------------------------------ */

type BadgeVariant = "default" | "critical" | "high" | "medium" | "low" | "info" | "success" | "outline";

const LEVEL_LABEL: Record<ExposureLevel, string> = {
  not_observed: "Not observed",
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
};

const LEVEL_VARIANT: Record<ExposureLevel, BadgeVariant> = {
  not_observed: "outline",
  low: "low",
  medium: "medium",
  high: "high",
  critical: "critical",
};

const LEVEL_BAR: Record<ExposureLevel, string> = {
  not_observed: "bg-muted",
  low: "bg-low",
  medium: "bg-medium",
  high: "bg-high",
  critical: "bg-critical",
};

const COVERAGE_VARIANT: Record<Coverage, BadgeVariant> = {
  native: "success",
  partial: "medium",
  external: "outline",
};

const COVERAGE_HELP: Record<Coverage, string> = {
  native: "SentinelX delivers this control end to end.",
  partial: "SentinelX detects, validates or tracks it; enforcement lives elsewhere.",
  external: "Needs tooling or process outside SentinelX.",
};

const PRIORITY_LABEL: Record<Priority, string> = {
  p0: "P0 — do now",
  p1: "P1 — this quarter",
  p2: "P2 — hardening",
};

const CSF_LABEL: Record<CsfFunction, string> = {
  govern: "Govern",
  identify: "Identify",
  protect: "Protect",
  detect: "Detect",
  respond: "Respond",
  recover: "Recover",
};

const TREND_LABEL: Record<Trend, string> = {
  rising: "Rising",
  steady: "Steady",
  emerging: "Emerging",
};

const EVIDENCE_LABEL: Record<EvidenceKind, string> = {
  cve: "CVE",
  technique: "ATT&CK",
  cwe: "CWE",
  keyword: "keyword",
};

const METHOD_LABEL: Record<ReproMethod, string> = {
  scan: "Scan",
  pentest: "Pentest",
  dast: "API DAST",
  bas: "BAS simulation",
  ai_audit: "AI audit",
  hunt: "Hunt",
  graph: "Attack graph",
  tabletop: "Tabletop drill",
};

const SAFETY_LABEL: Record<ReproSafety, string> = {
  safe_simulation: "Safe simulation",
  authorized_test: "Authorized test only",
  tabletop: "Tabletop",
};

const SAFETY_VARIANT: Record<ReproSafety, BadgeVariant> = {
  safe_simulation: "success",
  authorized_test: "high",
  tabletop: "info",
};

const PRIORITY_VARIANT: Record<Priority, BadgeVariant> = {
  p0: "critical",
  p1: "high",
  p2: "info",
};

function humanize(s: string): string {
  return s
    .split("_")
    .map((w) => (w === "ai" ? "AI" : w.charAt(0).toUpperCase() + w.slice(1)))
    .join(" ");
}

function severityVariant(s: string): BadgeVariant {
  switch (s) {
    case "critical":
    case "high":
    case "medium":
    case "low":
    case "info":
      return s;
    default:
      return "default";
  }
}

/** Link a technique id to MITRE ATT&CK or ATLAS. */
function techniqueUrl(id: string): string {
  if (id.startsWith("AML.")) {
    return `https://atlas.mitre.org/techniques/${id}`;
  }
  const [base, sub] = id.split(".");
  return sub === undefined
    ? `https://attack.mitre.org/techniques/${base}/`
    : `https://attack.mitre.org/techniques/${base}/${sub}/`;
}

function ScoreBar({ score, level }: { score: number; level: ExposureLevel }) {
  return (
    <div
      className="h-1.5 w-full overflow-hidden rounded-full bg-muted"
      role="meter"
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={score}
      aria-label={`Exposure score ${score} of 100`}
    >
      <div
        className={cn("h-full rounded-full", LEVEL_BAR[level])}
        style={{ width: `${Math.max(score, level === "not_observed" ? 0 : 3)}%` }}
      />
    </div>
  );
}

function Kpi({
  label,
  value,
  hint,
  tone,
}: {
  label: string;
  value: React.ReactNode;
  hint?: string;
  tone?: "critical" | "high" | "default";
}) {
  return (
    <div className="rounded-lg border border-border bg-card p-4">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p
        className={cn(
          "mt-1 text-2xl font-semibold tabular-nums",
          tone === "critical" && "text-critical",
          tone === "high" && "text-high",
        )}
      >
        {value}
      </p>
      {hint !== undefined ? (
        <p className="mt-1 text-[11px] text-muted-foreground">{hint}</p>
      ) : null}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Main component                                                      */
/* ------------------------------------------------------------------ */

interface ThreatLandscapeClientProps {
  catalog: ThreatCatalog;
  exposure: ExposureReport | null;
  initialCaseId?: string | undefined;
}

export function ThreatLandscapeClient({
  catalog,
  exposure,
  initialCaseId,
}: ThreatLandscapeClientProps): React.JSX.Element {
  const exposureById = React.useMemo(() => {
    const m = new Map<string, CaseExposure>();
    for (const c of exposure?.cases ?? []) {
      m.set(c.case_id, c);
    }
    return m;
  }, [exposure]);

  // Highest exposure first (the API already sorts the report); cases the
  // report does not cover keep catalog order at the end.
  const orderedCases = React.useMemo(() => {
    const rank = new Map<string, number>();
    (exposure?.cases ?? []).forEach((c, i) => rank.set(c.case_id, i));
    return [...catalog.cases].sort(
      (a, b) => (rank.get(a.id) ?? 1_000) - (rank.get(b.id) ?? 1_000),
    );
  }, [catalog.cases, exposure]);

  const categories = React.useMemo(
    () => Array.from(new Set(catalog.cases.map((c) => c.category))).sort(),
    [catalog.cases],
  );
  const [category, setCategory] = React.useState<string>("all");
  const visibleCases = orderedCases.filter(
    (c) => category === "all" || c.category === category,
  );

  const [selectedId, setSelectedId] = React.useState<string>(
    initialCaseId !== undefined && catalog.cases.some((c) => c.id === initialCaseId)
      ? initialCaseId
      : (orderedCases[0]?.id ?? ""),
  );
  const selected = catalog.cases.find((c) => c.id === selectedId) ?? orderedCases[0];

  const coverageTotals = React.useMemo(() => {
    const t: Record<Coverage, number> = { native: 0, partial: 0, external: 0 };
    for (const c of catalog.cases) {
      for (const d of c.defenses) {
        t[d.sentinelx.coverage] += 1;
      }
    }
    return t;
  }, [catalog.cases]);
  const aiCases = catalog.cases.filter(
    (c) => c.category.startsWith("ai_") || c.attack_chain.some((s) => s.ai_role !== undefined),
  ).length;

  return (
    <div className="flex flex-col gap-6">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Radar className="h-4 w-4 text-accent" aria-hidden />
            Threat Landscape
          </CardTitle>
          <CardDescription>
            The attack cases organisations face today — with focus on attackers
            who use AI to move faster and find gaps nobody looked at — how they
            operate step by step, how we stop them, and how exposed this tenant
            is based on its own findings.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <p className="text-[11px] text-muted-foreground">
            Catalog v{catalog.version} · curated {catalog.as_of}.{" "}
            {catalog.coverage_note}
          </p>
        </CardContent>
      </Card>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        <Kpi
          label="Attack cases tracked"
          value={catalog.cases.length}
          hint={`${aiCases} with an AI-accelerated stage`}
        />
        <Kpi
          label="Critical exposure"
          value={exposure?.summary.critical ?? "—"}
          tone="critical"
          hint="cases with strong evidence in your findings"
        />
        <Kpi
          label="High exposure"
          value={exposure?.summary.high ?? "—"}
          tone="high"
        />
        <Kpi
          label="Findings correlated"
          value={
            exposure === null
              ? "—"
              : `${exposure.findings_matched}/${exposure.findings_considered}`
          }
          hint={exposure?.truncated === true ? "first 10,000 findings only" : "active findings tied to a case"}
        />
        <Kpi
          label="Defenses SentinelX supports"
          value={`${coverageTotals.native + coverageTotals.partial}/${
            coverageTotals.native + coverageTotals.partial + coverageTotals.external
          }`}
          hint={`${coverageTotals.native} native · ${coverageTotals.partial} partial · ${coverageTotals.external} external`}
        />
      </div>

      {exposure === null ? (
        <div className="flex items-start gap-2 rounded-lg border border-medium/40 bg-medium/10 p-3 text-xs">
          <AlertTriangle className="mt-0.5 h-4 w-4 text-medium" aria-hidden />
          <span>
            Exposure scoring is unavailable right now (the findings repository
            did not answer). The case review below is still current.
          </span>
        </div>
      ) : null}

      <div className="grid gap-6 lg:grid-cols-[minmax(0,22rem)_minmax(0,1fr)]">
        {/* ---------------- Case list ---------------- */}
        <div className="flex flex-col gap-3">
          <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter by category">
            {["all", ...categories].map((c) => (
              <button
                key={c}
                type="button"
                onClick={() => setCategory(c)}
                aria-pressed={category === c}
                className={cn(
                  "rounded-full border px-2.5 py-0.5 text-[11px]",
                  category === c
                    ? "border-accent bg-accent/15 text-accent"
                    : "border-border text-muted-foreground hover:text-foreground",
                )}
              >
                {c === "all" ? "All" : humanize(c)}
              </button>
            ))}
          </div>
          <ul className="flex flex-col gap-2" aria-label="Attack cases">
            {visibleCases.map((c) => {
              const ex = exposureById.get(c.id);
              const level: ExposureLevel = ex?.level ?? "not_observed";
              const active = c.id === selected?.id;
              return (
                <li key={c.id}>
                  <button
                    type="button"
                    onClick={() => setSelectedId(c.id)}
                    aria-current={active ? "true" : undefined}
                    className={cn(
                      "w-full rounded-lg border p-3 text-left transition-colors",
                      active
                        ? "border-accent bg-accent/10"
                        : "border-border bg-card hover:border-accent/50",
                    )}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <span className="text-sm font-medium leading-snug">{c.title}</span>
                      <Badge variant={c.severity}>{c.severity}</Badge>
                    </div>
                    <div className="mt-2 flex items-center gap-2 text-[11px] text-muted-foreground">
                      <span>{humanize(c.category)}</span>
                      <span aria-hidden>·</span>
                      <span className="inline-flex items-center gap-1">
                        <TrendingUp className="h-3 w-3" aria-hidden />
                        {TREND_LABEL[c.trend]}
                      </span>
                      <span className="ml-auto">
                        <Badge variant={LEVEL_VARIANT[level]}>
                          {ex === undefined ? "No data" : `${LEVEL_LABEL[level]} · ${ex.score}`}
                        </Badge>
                      </span>
                    </div>
                    <div className="mt-2">
                      <ScoreBar score={ex?.score ?? 0} level={level} />
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        </div>

        {/* ---------------- Case detail ---------------- */}
        {selected !== undefined ? (
          <CaseDetail
            key={selected.id}
            tcase={selected}
            exposure={exposureById.get(selected.id)}
            exposureAvailable={exposure !== null}
          />
        ) : null}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Detail panel                                                        */
/* ------------------------------------------------------------------ */

function CaseDetail({
  tcase,
  exposure,
  exposureAvailable,
}: {
  tcase: ThreatCase;
  exposure: CaseExposure | undefined;
  exposureAvailable: boolean;
}) {
  const level: ExposureLevel = exposure?.level ?? "not_observed";
  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <CardTitle className="text-base">{tcase.title}</CardTitle>
            <CardDescription className="mt-1">
              {humanize(tcase.category)} · {TREND_LABEL[tcase.trend]} · inherent severity{" "}
              {tcase.severity}
            </CardDescription>
          </div>
          <div className="flex w-44 flex-col items-end">
            <Badge variant={LEVEL_VARIANT[level]}>
              Exposure: {LEVEL_LABEL[level]}
              {exposure !== undefined ? ` · ${exposure.score}` : ""}
            </Badge>
            <div className="mt-2 w-full">
              <ScoreBar score={exposure?.score ?? 0} level={level} />
            </div>
          </div>
        </div>
      </CardHeader>
      <CardContent>
        <Tabs defaultValue="overview">
          <TabsList className="mb-4">
            <TabsTrigger value="overview">Case review</TabsTrigger>
            <TabsTrigger value="process">Attacker process</TabsTrigger>
            <TabsTrigger value="defense">Our defense</TabsTrigger>
            <TabsTrigger value="exposure">
              Our exposure
              {exposure !== undefined && exposure.matched_findings_total > 0
                ? ` (${exposure.matched_findings_total})`
                : ""}
            </TabsTrigger>
            <TabsTrigger value="validate">Validate in SentinelX</TabsTrigger>
            <TabsTrigger value="brief">CISO brief</TabsTrigger>
          </TabsList>

          <TabsContent value="overview">
            <OverviewTab tcase={tcase} />
          </TabsContent>
          <TabsContent value="process">
            <ProcessTab tcase={tcase} />
          </TabsContent>
          <TabsContent value="defense">
            <DefenseTab tcase={tcase} />
          </TabsContent>
          <TabsContent value="exposure">
            <ExposureTab exposure={exposure} available={exposureAvailable} />
          </TabsContent>
          <TabsContent value="validate">
            <ValidateTab tcase={tcase} />
          </TabsContent>
          <TabsContent value="brief">
            <CisoBriefTab caseId={tcase.id} />
          </TabsContent>
        </Tabs>
      </CardContent>
    </Card>
  );
}

function OverviewTab({ tcase }: { tcase: ThreatCase }) {
  return (
    <div className="flex flex-col gap-5 text-sm">
      <p className="leading-relaxed">{tcase.summary}</p>

      <div className="rounded-lg border border-accent/40 bg-accent/10 p-3">
        <p className="flex items-center gap-1.5 text-xs font-semibold text-accent">
          <Bot className="h-3.5 w-3.5" aria-hidden />
          How AI accelerates this attack
        </p>
        <p className="mt-1 leading-relaxed">{tcase.ai_acceleration}</p>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <div>
          <p className="text-xs font-semibold text-muted-foreground">Attacker objective</p>
          <p className="mt-1">{tcase.attacker_objective}</p>
        </div>
        <div>
          <p className="text-xs font-semibold text-muted-foreground">Typical targets</p>
          <div className="mt-1 flex flex-wrap gap-1.5">
            {tcase.targets.map((t) => (
              <Badge key={t} variant="outline" className="normal-case tracking-normal">
                {t}
              </Badge>
            ))}
          </div>
        </div>
      </div>

      <div>
        <p className="text-xs font-semibold text-muted-foreground">
          Publicly reported incidents
        </p>
        <ul className="mt-2 flex flex-col gap-2">
          {tcase.public_references.map((r) => (
            <li key={r.name} className="rounded-md border border-border p-2.5">
              <p className="text-xs font-medium">
                <span className="mr-2 font-mono text-muted-foreground">{r.year}</span>
                {r.name}
              </p>
              <p className="mt-1 text-xs text-muted-foreground">{r.detail}</p>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

function ProcessTab({ tcase }: { tcase: ThreatCase }) {
  const defendersByStage = new Map<number, Defense[]>();
  for (const d of tcase.defenses) {
    for (const s of d.breaks_stages) {
      defendersByStage.set(s, [...(defendersByStage.get(s) ?? []), d]);
    }
  }
  return (
    <ol className="relative flex flex-col gap-4 border-l border-border pl-6">
      {tcase.attack_chain.map((s) => (
        <li key={s.order} className="relative">
          <span
            className="absolute -left-[2.15rem] flex h-6 w-6 items-center justify-center rounded-full border border-critical/50 bg-critical/15 text-[11px] font-semibold text-critical"
            aria-hidden
          >
            {s.order}
          </span>
          <div className="rounded-lg border border-border p-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="flex items-center gap-1 text-sm font-semibold">
                <Swords className="h-3.5 w-3.5 text-critical" aria-hidden />
                {s.phase}
              </span>
              {s.techniques.map((t) => (
                <a
                  key={t}
                  href={techniqueUrl(t)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-0.5 rounded border border-border px-1.5 py-px font-mono text-[10px] text-muted-foreground hover:text-accent"
                >
                  {t}
                  <ExternalLink className="h-2.5 w-2.5" aria-hidden />
                </a>
              ))}
            </div>
            <p className="mt-2 text-sm leading-relaxed">{s.attacker_action}</p>
            {s.ai_role !== undefined ? (
              <p className="mt-2 flex items-start gap-1.5 rounded-md bg-accent/10 p-2 text-xs">
                <Bot className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" aria-hidden />
                <span>
                  <span className="font-semibold text-accent">AI role: </span>
                  {s.ai_role}
                </span>
              </p>
            ) : null}
            <div className="mt-2">
              <p className="flex items-center gap-1 text-[11px] font-semibold text-muted-foreground">
                <Eye className="h-3 w-3" aria-hidden />
                What to watch for
              </p>
              <ul className="mt-1 list-disc pl-5 text-xs text-muted-foreground">
                {s.detection_signals.map((d) => (
                  <li key={d}>{d}</li>
                ))}
              </ul>
            </div>
            <p className="mt-2 flex flex-wrap items-center gap-1 text-[11px]">
              <ShieldCheck className="h-3 w-3 text-success" aria-hidden />
              <span className="text-muted-foreground">Broken by:</span>
              {(defendersByStage.get(s.order) ?? []).map((d) => (
                <Badge key={d.id} variant="success" className="normal-case tracking-normal">
                  {d.title}
                </Badge>
              ))}
            </p>
          </div>
        </li>
      ))}
    </ol>
  );
}

function DefenseTab({ tcase }: { tcase: ThreatCase }) {
  const priorities: Priority[] = ["p0", "p1", "p2"];
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap gap-3 text-[11px] text-muted-foreground">
        {(["native", "partial", "external"] as Coverage[]).map((c) => (
          <span key={c} className="flex items-center gap-1.5">
            <Badge variant={COVERAGE_VARIANT[c]}>{c}</Badge>
            {COVERAGE_HELP[c]}
          </span>
        ))}
      </div>
      {priorities.map((p) => {
        const items = tcase.defenses.filter((d) => d.priority === p);
        if (items.length === 0) return null;
        return (
          <section key={p}>
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
              {PRIORITY_LABEL[p]}
            </h3>
            <div className="flex flex-col gap-2">
              {items.map((d) => (
                <div key={d.id} className="rounded-lg border border-border p-3">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <p className="text-sm font-medium">{d.title}</p>
                    <div className="flex gap-1.5">
                      <Badge variant="info">{CSF_LABEL[d.csf_function]}</Badge>
                      <Badge variant={COVERAGE_VARIANT[d.sentinelx.coverage]}>
                        {d.sentinelx.coverage}
                      </Badge>
                    </div>
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">
                    {d.description}
                  </p>
                  <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]">
                    <span className="text-muted-foreground">
                      Breaks stage{d.breaks_stages.length > 1 ? "s" : ""}{" "}
                      {d.breaks_stages.join(", ")}
                    </span>
                    <span className="flex items-center gap-1">
                      <span className="text-muted-foreground">In SentinelX:</span>
                      {d.sentinelx.route !== undefined ? (
                        <Link
                          href={d.sentinelx.route}
                          className="inline-flex items-center gap-0.5 text-accent hover:underline"
                        >
                          {d.sentinelx.module}
                          <ArrowRight className="h-3 w-3" aria-hidden />
                        </Link>
                      ) : (
                        <span>{d.sentinelx.module}</span>
                      )}
                      {d.sentinelx.api !== undefined ? (
                        <code className="rounded bg-muted px-1 py-px text-[10px]">
                          {d.sentinelx.api}
                        </code>
                      ) : null}
                    </span>
                  </div>
                  {d.sentinelx.note !== undefined ? (
                    <p className="mt-1 text-[11px] italic text-muted-foreground">
                      {d.sentinelx.note}
                    </p>
                  ) : null}
                </div>
              ))}
            </div>
          </section>
        );
      })}
    </div>
  );
}

function ExposureTab({
  exposure,
  available,
}: {
  exposure: CaseExposure | undefined;
  available: boolean;
}) {
  if (!available || exposure === undefined) {
    return (
      <p className="text-sm text-muted-foreground">
        Exposure scoring is unavailable. Review the attacker process and
        defenses, and validate with a pentest or BAS run.
      </p>
    );
  }
  if (exposure.matched_findings_total === 0) {
    return (
      <div className="flex flex-col gap-3 text-sm">
        <p>
          SentinelX holds <strong>no findings</strong> that tie this tenant to
          this case.
        </p>
        <p className="text-xs text-muted-foreground">
          This is not proof of safety — it only means nothing has been
          observed yet. AI-driven attackers will look for exactly the gaps you
          have not scanned. Validate before you trust it:
        </p>
        <div className="flex flex-wrap gap-2 text-xs">
          <Link href="/dashboard/scans" className="rounded-md border border-border px-2.5 py-1 hover:border-accent">
            Run discovery scans
          </Link>
          <Link href="/dashboard/pentest" className="rounded-md border border-border px-2.5 py-1 hover:border-accent">
            Start a pentest
          </Link>
          <Link href="/dashboard/bas" className="rounded-md border border-border px-2.5 py-1 hover:border-accent">
            Simulate with BAS
          </Link>
        </div>
      </div>
    );
  }
  return (
    <div className="flex flex-col gap-3">
      <p className="text-xs text-muted-foreground">
        {exposure.matched_findings_total} active finding
        {exposure.matched_findings_total === 1 ? "" : "s"} match this case
        {exposure.kev_matches > 0 ? (
          <>
            {" "}— <span className="font-semibold text-critical">{exposure.kev_matches} on the CISA KEV list</span>{" "}
            (actively exploited in the wild)
          </>
        ) : null}
        . Fix these first: each one is a step of the attacker process already
        available to them.
        {exposure.matches.length < exposure.matched_findings_total
          ? ` Showing the top ${exposure.matches.length}.`
          : ""}
      </p>
      <div className="overflow-x-auto rounded-lg border border-border">
        <table className="w-full text-left text-xs">
          <thead className="bg-muted/50 text-muted-foreground">
            <tr>
              <th className="px-3 py-2 font-medium">Finding</th>
              <th className="px-3 py-2 font-medium">Severity</th>
              <th className="px-3 py-2 font-medium">Status</th>
              <th className="px-3 py-2 font-medium">Why it matches</th>
            </tr>
          </thead>
          <tbody>
            {exposure.matches.map((m) => (
              <tr key={m.finding_id} className="border-t border-border">
                <td className="px-3 py-2">
                  <Link
                    href={`/dashboard/findings/${encodeURIComponent(m.finding_id)}`}
                    className="text-accent hover:underline"
                  >
                    {m.title}
                  </Link>
                  {m.kev ? (
                    <Badge variant="critical" className="ml-2">
                      KEV
                    </Badge>
                  ) : null}
                </td>
                <td className="px-3 py-2">
                  <Badge variant={severityVariant(m.severity)}>{m.severity}</Badge>
                </td>
                <td className="px-3 py-2 text-muted-foreground">{m.status}</td>
                <td className="px-3 py-2">
                  <div className="flex flex-wrap gap-1">
                    {m.evidence.map((e) => (
                      <span
                        key={`${e.kind}:${e.value}`}
                        className="rounded border border-border px-1.5 py-px font-mono text-[10px]"
                      >
                        {EVIDENCE_LABEL[e.kind]} {e.value}
                      </span>
                    ))}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Validate tab — safe in-platform reproduction steps                  */
/* ------------------------------------------------------------------ */

function ValidateTab({ tcase }: { tcase: ThreatCase }) {
  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-start gap-2 rounded-lg border border-high/40 bg-high/10 p-3 text-xs">
        <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-high" aria-hidden />
        <span>
          <strong>Validate, don&apos;t exploit.</strong> Run these only against
          assets you own, in staging or an authorized engagement with Rules of
          Engagement. BAS runs in safe-simulation mode and never harms
          production (TRD §3.3 safety ladder); steps marked{" "}
          <em>Authorized test only</em> actively probe a target and need written
          authorization first.
        </span>
      </div>
      <ol className="flex flex-col gap-3">
        {tcase.reproduction.map((r, i) => (
          <li key={r.title} className="rounded-lg border border-border p-3">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <p className="flex items-center gap-2 text-sm font-medium">
                <FlaskConical className="h-4 w-4 text-accent" aria-hidden />
                <span className="text-muted-foreground">{i + 1}.</span>
                {r.title}
              </p>
              <div className="flex gap-1.5">
                <Badge variant="outline">{METHOD_LABEL[r.method]}</Badge>
                <Badge variant={SAFETY_VARIANT[r.safety]}>{SAFETY_LABEL[r.safety]}</Badge>
              </div>
            </div>
            <p className="mt-1.5 text-xs text-muted-foreground">
              <span className="font-semibold">Goal: </span>
              {r.objective}
            </p>
            <ol className="mt-2 list-decimal pl-5 text-xs">
              {r.steps.map((s) => (
                <li key={s} className="mb-0.5">
                  {s}
                </li>
              ))}
            </ol>
            <p className="mt-2 flex items-start gap-1.5 rounded-md bg-muted/40 p-2 text-xs">
              <Eye className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" aria-hidden />
              <span>
                <span className="font-semibold">Positive result: </span>
                {r.expected_result}
              </span>
            </p>
            <p className="mt-2 flex flex-wrap items-center gap-2 text-[11px]">
              <span className="text-muted-foreground">Run in:</span>
              {r.route !== undefined && r.route !== null ? (
                <Link
                  href={r.route}
                  className="inline-flex items-center gap-0.5 text-accent hover:underline"
                >
                  {r.module}
                  <ArrowRight className="h-3 w-3" aria-hidden />
                </Link>
              ) : (
                <span>{r.module}</span>
              )}
              {r.api !== undefined && r.api !== null ? (
                <code className="rounded bg-muted px-1 py-px text-[10px]">{r.api}</code>
              ) : null}
            </p>
          </li>
        ))}
      </ol>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* CISO brief tab — fetches the generated recap report                 */
/* ------------------------------------------------------------------ */

function CisoBriefTab({ caseId }: { caseId: string }) {
  const [report, setReport] = React.useState<CaseReport | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    setReport(null);
    fetch(`/api/threat-landscape/report/${encodeURIComponent(caseId)}`)
      .then(async (res) => {
        const body = (await res.json()) as { data?: CaseReport; error?: { message?: string } };
        if (!active) return;
        if (!res.ok || body.data === undefined) {
          setError(body.error?.message ?? `report unavailable (${res.status})`);
          return;
        }
        setReport(body.data);
      })
      .catch(() => {
        if (active) setError("report request failed");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [caseId]);

  if (loading) {
    return (
      <p className="flex items-center gap-2 text-sm text-muted-foreground">
        <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
        Generating CISO recap…
      </p>
    );
  }
  if (error !== null || report === null) {
    return (
      <p className="text-sm text-muted-foreground">
        The CISO recap could not be generated{error !== null ? `: ${error}` : ""}.
      </p>
    );
  }

  function downloadMarkdown(): void {
    if (report === null) return;
    const md = reportToMarkdown(report);
    const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `threat-brief-${report.case_id}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  const ex = report.exposure;
  const level = ex.level;
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-muted-foreground">
          Generated {new Date(report.generated_at).toLocaleString()} ·{" "}
          {report.findings_scanned} findings scanned
          {report.truncated ? " (capped)" : ""}
        </p>
        <div className="flex gap-2">
          <Button variant="outline" onClick={() => window.print()}>
            <Printer className="h-4 w-4" aria-hidden /> Print
          </Button>
          <Button variant="outline" onClick={downloadMarkdown}>
            <Download className="h-4 w-4" aria-hidden /> Download .md
          </Button>
        </div>
      </div>

      <div
        className={cn(
          "rounded-lg border p-3 text-sm font-medium",
          level === "critical" || ex.kev_matches > 0
            ? "border-critical/50 bg-critical/10 text-critical"
            : level === "high"
              ? "border-high/50 bg-high/10 text-high"
              : "border-border bg-muted/40",
        )}
      >
        <span className="flex items-center gap-2">
          <FileText className="h-4 w-4" aria-hidden />
          {report.bottom_line}
        </span>
      </div>

      <section>
        <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          Executive summary
        </h3>
        <p className="text-sm leading-relaxed">{report.executive_summary}</p>
      </section>

      <section className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Kpi label="Exposure" value={`${LEVEL_LABEL[level]} · ${ex.score}`} />
        <Kpi label="Findings matched" value={ex.matched_findings_total} />
        <Kpi
          label="On CISA KEV"
          value={ex.kev_matches}
          tone={ex.kev_matches > 0 ? "critical" : "default"}
        />
        <Kpi label="Inherent severity" value={humanize(report.severity)} />
      </section>

      <section>
        <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          Directives for the security team
        </h3>
        <div className="overflow-x-auto rounded-lg border border-border">
          <table className="w-full text-left text-xs">
            <thead className="bg-muted/50 text-muted-foreground">
              <tr>
                <th className="px-3 py-2 font-medium">#</th>
                <th className="px-3 py-2 font-medium">Priority</th>
                <th className="px-3 py-2 font-medium">Directive</th>
                <th className="px-3 py-2 font-medium">Owner</th>
                <th className="px-3 py-2 font-medium">SLA</th>
                <th className="px-3 py-2 font-medium">In SentinelX</th>
              </tr>
            </thead>
            <tbody>
              {report.directives.map((d) => (
                <tr key={d.order} className="border-t border-border align-top">
                  <td className="px-3 py-2 tabular-nums text-muted-foreground">{d.order}</td>
                  <td className="px-3 py-2">
                    <Badge variant={PRIORITY_VARIANT[d.priority]}>{d.priority.toUpperCase()}</Badge>
                  </td>
                  <td className="px-3 py-2">
                    <p className="font-medium">{d.action}</p>
                    <p className="mt-0.5 text-[11px] text-muted-foreground">{d.rationale}</p>
                  </td>
                  <td className="px-3 py-2">{d.owner}</td>
                  <td className="px-3 py-2">{d.suggested_sla}</td>
                  <td className="px-3 py-2">
                    {d.sentinelx_route !== undefined && d.sentinelx_route !== null ? (
                      <Link href={d.sentinelx_route} className="text-accent hover:underline">
                        {d.sentinelx_module}
                      </Link>
                    ) : (
                      <span>{d.sentinelx_module}</span>
                    )}
                    <Badge variant={COVERAGE_VARIANT[d.coverage]} className="ml-1.5">
                      {d.coverage}
                    </Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <p className="text-[11px] text-muted-foreground">
        SLAs are suggestions from the catalog&apos;s priority model — adjust to
        your risk appetite. Owners map NIST CSF 2.0 functions to typical teams.
      </p>
    </div>
  );
}

function reportToMarkdown(r: CaseReport): string {
  const ex = r.exposure;
  const lines: string[] = [];
  lines.push(`# Threat brief — ${r.title}`);
  lines.push("");
  lines.push(`_Generated ${r.generated_at} · SentinelX Threat Landscape · tenant-specific — handle as confidential._`);
  lines.push("");
  lines.push(`**Bottom line:** ${r.bottom_line}`);
  lines.push("");
  lines.push(
    `- Category: ${humanize(r.category)}  |  Trend: ${r.trend}  |  Inherent severity: ${r.severity}`,
  );
  lines.push(
    `- Exposure: ${LEVEL_LABEL[ex.level]} (${ex.score}/100)  |  Findings matched: ${ex.matched_findings_total}  |  On CISA KEV: ${ex.kev_matches}`,
  );
  lines.push("");
  lines.push("## Executive summary");
  lines.push(r.executive_summary);
  lines.push("");
  lines.push("## What is happening");
  lines.push(r.summary);
  lines.push("");
  lines.push(`**How AI accelerates it:** ${r.ai_acceleration}`);
  lines.push("");
  lines.push(`**Attacker objective:** ${r.attacker_objective}`);
  lines.push("");
  if (ex.matches.length > 0) {
    lines.push("## Correlated findings (fix first)");
    lines.push("| Finding | Severity | Status | KEV | Evidence |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const m of ex.matches) {
      const ev = m.evidence.map((e) => `${EVIDENCE_LABEL[e.kind]} ${e.value}`).join("; ");
      lines.push(
        `| ${m.title} | ${m.severity} | ${m.status} | ${m.kev ? "yes" : "no"} | ${ev} |`,
      );
    }
    lines.push("");
  }
  lines.push("## Directives for the security team");
  lines.push("| # | Priority | Directive | Owner | SLA | SentinelX | Coverage |");
  lines.push("| --- | --- | --- | --- | --- | --- | --- |");
  for (const d of r.directives) {
    const where = d.sentinelx_route ?? d.sentinelx_module;
    lines.push(
      `| ${d.order} | ${d.priority.toUpperCase()} | ${d.action} | ${d.owner} | ${d.suggested_sla} | ${where} | ${d.coverage} |`,
    );
  }
  lines.push("");
  lines.push("## How to validate in SentinelX (safely)");
  for (const rep of r.reproduction) {
    lines.push(`### ${rep.title}  _(${METHOD_LABEL[rep.method]} · ${SAFETY_LABEL[rep.safety]})_`);
    lines.push(`Goal: ${rep.objective}`);
    for (const s of rep.steps) lines.push(`1. ${s}`);
    lines.push(`Positive result: ${rep.expected_result}`);
    lines.push(`Run in: ${rep.route ?? rep.module}${rep.api ? ` (${rep.api})` : ""}`);
    lines.push("");
  }
  return lines.join("\n");
}
