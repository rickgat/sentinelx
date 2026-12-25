"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { Download, Play } from "lucide-react";

import { useToast } from "@/components/toast";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import type { EvidenceBundle, EvidenceRun } from "@/lib/types";

interface Envelope<T> {
  data?: T;
  error?: { message?: string };
}

interface Props {
  /** Stored bundles, newest first; `null` when they could not be loaded. */
  bundles: ReadonlyArray<EvidenceBundle> | null;
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, init);
  const parsed: Envelope<T> = await res.json().catch(() => ({}));
  if (!res.ok || parsed.data === undefined) {
    throw new Error(parsed.error?.message ?? `Request failed (${res.status})`);
  }
  return parsed.data;
}

export function EvidenceClient({ bundles }: Props) {
  const toast = useToast();
  const router = useRouter();
  const [run, setRun] = React.useState<EvidenceRun | null>(null);
  const [busy, setBusy] = React.useState<string | null>(null);

  async function guarded(label: string, action: () => Promise<void>) {
    setBusy(label);
    try {
      await action();
    } catch (err) {
      const message = err instanceof Error ? err.message : "Request failed";
      toast.push({ kind: "error", message });
    } finally {
      setBusy(null);
    }
  }

  const collect = () =>
    guarded("collect", async () => {
      const result = await call<EvidenceRun>("/api/compliance/evidence/run", { method: "POST" });
      setRun(result);
      toast.push({ kind: "success", message: `Collected ${result.files} evidence files.` });
      router.refresh();
    });

  const download = (id: string) =>
    guarded(id, async () => {
      const file = await call<{ filename: string; inline_payload: string }>(
        `/api/compliance/evidence/bundles/${encodeURIComponent(id)}`,
      );
      const bytes = Uint8Array.from(atob(file.inline_payload), (c) => c.charCodeAt(0));
      const url = URL.createObjectURL(new Blob([bytes]));
      const link = document.createElement("a");
      link.href = url;
      link.download = file.filename;
      link.click();
      URL.revokeObjectURL(url);
    });

  return (
    <div className="space-y-6">
      <Button type="button" onClick={collect} disabled={busy !== null}>
        <Play className="h-4 w-4" aria-hidden />
        {busy === "collect" ? "Collecting…" : "Collect evidence"}
      </Button>

      {run !== null ? (
        <section className="space-y-2" aria-label="Collected files">
          <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            Collected files ({run.files})
          </h4>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Control</TableHead>
                <TableHead>File</TableHead>
                <TableHead>SHA-256</TableHead>
                <TableHead className="text-right">Size</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {run.artifacts.map((row) => (
                <TableRow key={row.id}>
                  <TableCell className="font-mono text-xs">{row.control_id}</TableCell>
                  <TableCell className="font-mono text-xs">{row.object_key}</TableCell>
                  <TableCell className="font-mono text-xs" title={row.sha256}>
                    {row.sha256.slice(0, 12)}…
                  </TableCell>
                  <TableCell className="text-right font-mono text-xs">
                    {formatBytes(row.size_bytes)}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </section>
      ) : null}

      <section className="space-y-2" aria-label="Evidence bundles">
        <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          Bundles
        </h4>
        {bundles === null ? (
          <p role="alert" className="text-xs text-critical">
            API unavailable — stored bundles could not be loaded.
          </p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Collected</TableHead>
                <TableHead>Bundle</TableHead>
                <TableHead>SHA-256</TableHead>
                <TableHead>Status</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {bundles.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={5}
                    className="py-8 text-center text-xs text-muted-foreground"
                  >
                    No evidence collected yet.
                  </TableCell>
                </TableRow>
              ) : (
                bundles.map((bundle) => (
                  <TableRow key={bundle.run_id}>
                    <TableCell className="text-xs">
                      {bundle.started_at.slice(0, 16).replace("T", " ")}
                    </TableCell>
                    <TableCell className="font-mono text-xs">{bundle.bundle_key}</TableCell>
                    <TableCell className="font-mono text-xs" title={bundle.bundle_sha256}>
                      {bundle.bundle_sha256.slice(0, 12)}…
                    </TableCell>
                    <TableCell>
                      {(bundle.finished_at ?? null) === null ? (
                        <Badge variant="medium">running</Badge>
                      ) : (
                        <Badge variant="success">complete</Badge>
                      )}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        onClick={() => download(bundle.run_id)}
                        disabled={busy !== null}
                      >
                        <Download className="h-3.5 w-3.5" aria-hidden />
                        Download
                      </Button>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        )}
      </section>
    </div>
  );
}

function formatBytes(bytes: number): string {
  return bytes < 1024 ? `${bytes} B` : `${(bytes / 1024).toFixed(1)} KB`;
}
