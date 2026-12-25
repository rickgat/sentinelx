"use client";

import * as React from "react";
import Link from "next/link";
import { MessageSquareCode } from "lucide-react";
import ReactMarkdown from "react-markdown";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { cn } from "@/lib/utils";

/** Earlier turns sent with each question; sx-api trims them to its budget. */
const MAX_HISTORY_TURNS = 8;

const EXAMPLES = [
  "Temuan mana yang harus saya perbaiki dulu, dan kenapa?",
  "Aset mana yang paling berisiko?",
  "How do I fix the top finding and verify the fix?",
];

type Role = "user" | "assistant";

interface Message {
  id: number;
  role: Role;
  text: string;
  at: string;
  sources?: ReadonlyArray<Source>;
  unverifiedCves?: ReadonlyArray<string>;
  /** An error shown in the transcript; never sent back as context. */
  failed?: boolean;
}

interface Source {
  reference: string;
  kind: string;
  id: string;
  title: string;
  severity?: string;
}

interface ChatEnvelope {
  data?: {
    reply: string;
    model: string;
    sources?: Source[];
    unverified_cves?: string[];
  };
  error?: { code?: string; message?: string; request_id?: string };
}

interface BannerState {
  kind: "default" | "disabled" | "error" | "pending_approval";
  message: string;
  approvalToken?: string;
}

const PENDING_APPROVAL_REGEX = /\[pending-approval token=([0-9a-fA-F-]{36})\]/;

const DEFAULT_BANNER: BannerState = {
  kind: "default",
  message:
    "Answers draw on the findings and assets you can read. Counts and priority order are computed by SentinelX; explanations and fixes are written by the AI model, so check them before acting.",
};

/**
 * References such as [F1] are numbered per reply, so an earlier reply is sent
 * back with the record titles in their place.
 */
function toHistory(messages: ReadonlyArray<Message>) {
  return messages
    .filter((m) => m.failed !== true)
    .slice(-MAX_HISTORY_TURNS)
    .map((m) => ({
      role: m.role,
      content: (m.sources ?? []).reduce(
        (text, s) => text.replaceAll(`[${s.reference}]`, `("${s.title}")`),
        m.text,
      ),
    }));
}

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

function severityVariant(severity: string | undefined) {
  return SEVERITIES.find((s) => s === severity) ?? "outline";
}

/**
 * Model output is untrusted: no images or links, so a reply steered by
 * scanner text cannot load a URL or lead the reader to one.
 */
function Reply({ text }: { text: string }) {
  return (
    <div className="space-y-2 break-words [&_code]:rounded [&_code]:bg-background/60 [&_code]:px-1 [&_code]:font-mono [&_code]:text-xs [&_ol]:list-decimal [&_ol]:space-y-1 [&_ol]:pl-5 [&_pre]:overflow-x-auto [&_pre]:rounded-sx [&_pre]:bg-background/60 [&_pre]:p-2 [&_ul]:list-disc [&_ul]:space-y-1 [&_ul]:pl-5">
      <ReactMarkdown disallowedElements={["img", "a"]} unwrapDisallowed>
        {text}
      </ReactMarkdown>
    </div>
  );
}

function Sources({ sources }: { sources: ReadonlyArray<Source> }) {
  return (
    <ul className="mt-1 flex flex-wrap gap-1.5" aria-label="Records cited">
      {sources.map((s) => {
        const content = (
          <>
            <span className="font-mono">{s.reference}</span>
            {s.title}
            {s.severity !== undefined ? (
              <Badge variant={severityVariant(s.severity)}>{s.severity}</Badge>
            ) : null}
          </>
        );
        const chip =
          "inline-flex items-center gap-1.5 rounded-sx border border-border px-2 py-1 text-xs";
        return (
          <li key={s.reference}>
            {s.kind === "finding" ? (
              <Link
                href={`/dashboard/findings/${encodeURIComponent(s.id)}`}
                className={cn(chip, "hover:bg-muted")}
              >
                {content}
              </Link>
            ) : (
              <span className={chip}>{content}</span>
            )}
          </li>
        );
      })}
    </ul>
  );
}

export function CopilotClient() {
  const [messages, setMessages] = React.useState<ReadonlyArray<Message>>([]);
  const [draft, setDraft] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [banner, setBanner] = React.useState<BannerState>(DEFAULT_BANNER);
  const [modelLabel, setModelLabel] = React.useState<string | null>(null);
  const idRef = React.useRef(0);
  const scrollerRef = React.useRef<HTMLDivElement | null>(null);

  React.useEffect(() => {
    const el = scrollerRef.current;
    if (el !== null) {
      el.scrollTop = el.scrollHeight;
    }
  }, [messages, sending]);

  const append = React.useCallback(
    (role: Role, text: string, extra: Partial<Message> = {}) => {
      idRef.current += 1;
      const id = idRef.current;
      setMessages((current) => [
        ...current,
        { ...extra, id, role, text, at: new Date().toISOString() },
      ]);
    },
    [],
  );

  const submit = React.useCallback(
    async (text: string) => {
      const trimmed = text.trim();
      if (trimmed.length === 0 || sending) {
        return;
      }
      // 1. Optimistically render the user line + clear the draft.
      append("user", trimmed);
      setDraft("");
      setSending(true);

      // 2. `messages` from closure is the transcript before this question.
      const history = toHistory(messages);

      try {
        const res = await fetch("/api/copilot/chat", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          cache: "no-store",
          // SAFETY: never log this body — it carries the operator prompt.
          body: JSON.stringify({ prompt: trimmed, history }),
        });
        let parsed: ChatEnvelope = {};
        try {
          parsed = (await res.json()) as ChatEnvelope;
        } catch {
          parsed = {};
        }

        if (res.ok && parsed.data !== undefined) {
          append("assistant", parsed.data.reply, {
            sources: parsed.data.sources ?? [],
            unverifiedCves: parsed.data.unverified_cves ?? [],
          });
          setModelLabel(parsed.data.model);
          // P1-012 — if the reply carries a pending-approval marker, swap
          // the banner copy to point reviewers at the approvals queue.
          const match = PENDING_APPROVAL_REGEX.exec(parsed.data.reply);
          if (match !== null && match[1] !== undefined) {
            setBanner({
              kind: "pending_approval",
              message:
                "Action queued for human review. Review it on the Copilot Approvals page.",
              approvalToken: match[1],
            });
          } else {
            setBanner(DEFAULT_BANNER);
          }
          return;
        }

        const code = parsed.error?.code ?? "UNKNOWN";
        const message =
          parsed.error?.message ?? `Copilot request failed (HTTP ${res.status})`;

        // 422 with the disabled / config-rejection envelope: swap the
        // banner copy in place and surface the upstream message inline.
        if (res.status === 422) {
          setBanner({
            kind: "disabled",
            message: `AI Copilot is unavailable: ${message}`,
          });
          append("assistant", `Copilot unavailable — ${message}`, {
            failed: true,
          });
          return;
        }

        setBanner({
          kind: "error",
          message: `Copilot request failed (${code}): ${message}`,
        });
        append("assistant", `Error: ${message}`, { failed: true });
      } catch {
        const message = "Network error contacting the Copilot proxy.";
        setBanner({ kind: "error", message });
        append("assistant", `Error: ${message}`, { failed: true });
      } finally {
        setSending(false);
      }
    },
    [append, messages, sending],
  );

  function onFormSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void submit(draft);
  }

  function onKeyDown(event: React.KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      void submit(draft);
    }
  }

  const badgeVariant: "medium" | "low" | "critical" =
    banner.kind === "disabled" || banner.kind === "pending_approval"
      ? "medium"
      : banner.kind === "error"
        ? "critical"
        : "low";
  const badgeLabel =
    banner.kind === "disabled"
      ? "preview · disabled"
      : banner.kind === "error"
        ? "preview · error"
        : banner.kind === "pending_approval"
          ? "preview · pending approval"
          : modelLabel !== null
            ? `preview · ${modelLabel}`
            : "preview · live";

  const bannerClasses = cn(
    "mb-3 rounded-sx border px-3 py-2 text-xs",
    banner.kind === "default" && "border-medium/40 bg-medium/10 text-medium",
    banner.kind === "disabled" && "border-medium/40 bg-medium/10 text-medium",
    banner.kind === "pending_approval" &&
      "border-medium/40 bg-medium/10 text-medium",
    banner.kind === "error" && "border-critical/40 bg-critical/10 text-critical",
  );

  return (
    <div className="max-w-3xl space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <MessageSquareCode className="h-4 w-4 text-accent" aria-hidden />
            AI Copilot
            <Badge variant={badgeVariant} className="ml-2">
              {badgeLabel}
            </Badge>
          </CardTitle>
          <CardDescription>
            Ask about your findings, assets and priorities. Questions can be up
            to 4000 characters, and follow-ups keep the recent conversation in
            mind.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div role="alert" className={bannerClasses}>
            {banner.message}
            {banner.kind === "pending_approval" &&
            banner.approvalToken !== undefined ? (
              <>
                {" "}
                <a
                  href="/dashboard/copilot-approvals"
                  className="underline underline-offset-2 hover:text-foreground"
                >
                  Open Approvals
                </a>
                <span className="ml-1 font-mono text-[10px] opacity-70">
                  token={banner.approvalToken.slice(0, 8)}…
                </span>
              </>
            ) : null}
          </div>
          <div
            ref={scrollerRef}
            className="mb-3 max-h-[32rem] min-h-32 space-y-2 overflow-y-auto rounded-sx border border-border bg-background/40 p-3"
          >
            {messages.length === 0 && !sending ? (
              <div className="space-y-2 text-xs text-muted-foreground">
                <p>Type a question below, or start with one of these:</p>
                <div className="flex flex-wrap gap-2">
                  {EXAMPLES.map((q) => (
                    <button
                      key={q}
                      type="button"
                      onClick={() => void submit(q)}
                      className="rounded-sx border border-border px-2 py-1 text-left hover:bg-muted hover:text-foreground"
                    >
                      {q}
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              <>
                {messages.map((message) => (
                  <div
                    key={message.id}
                    className={cn(
                      "flex flex-col gap-0.5 rounded-sx px-3 py-2 text-sm",
                      message.role === "user"
                        ? "bg-accent/10 text-foreground"
                        : "bg-muted/40 text-foreground",
                    )}
                  >
                    <span className="text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">
                      {message.role === "user" ? "you" : "copilot"} ·{" "}
                      {message.at.slice(11, 19)}
                    </span>
                    {message.role === "user" ? (
                      <span className="whitespace-pre-wrap">
                        {message.text}
                      </span>
                    ) : (
                      <Reply text={message.text} />
                    )}
                    {message.sources !== undefined &&
                    message.sources.length > 0 ? (
                      <Sources sources={message.sources} />
                    ) : null}
                    {message.unverifiedCves !== undefined &&
                    message.unverifiedCves.length > 0 ? (
                      <p className="mt-1 text-xs text-medium">
                        Not in your workspace data, added by the model:{" "}
                        {message.unverifiedCves.join(", ")}. Check before
                        relying on it.
                      </p>
                    ) : null}
                  </div>
                ))}
                {sending ? (
                  <div
                    className="flex flex-col gap-0.5 rounded-sx bg-muted/40 px-3 py-2 text-sm text-foreground"
                    aria-live="polite"
                  >
                    <span className="text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">
                      copilot · thinking
                    </span>
                    <span className="text-muted-foreground">
                      Reading your findings and writing an answer…
                    </span>
                  </div>
                ) : null}
              </>
            )}
          </div>
          <form onSubmit={onFormSubmit} className="flex flex-col gap-2">
            <textarea
              value={draft}
              onChange={(event) => setDraft(event.currentTarget.value)}
              onKeyDown={onKeyDown}
              rows={3}
              disabled={sending}
              placeholder="Ask about your findings or assets. Enter to send, Shift+Enter for newline."
              className="w-full rounded-sx border border-border bg-transparent p-2 text-sm text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent disabled:cursor-not-allowed disabled:opacity-60"
            />
            <div className="flex items-center justify-between gap-2">
              <span className="text-[10px] uppercase tracking-wide text-muted-foreground">
                {sending
                  ? "Awaiting reply…"
                  : modelLabel !== null
                    ? `Last reply from ${modelLabel}`
                    : "Ready"}
              </span>
              <Button
                type="submit"
                disabled={sending || draft.trim().length === 0}
              >
                {sending ? "Sending…" : "Send"}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
