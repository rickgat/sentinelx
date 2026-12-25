import Link from "next/link";
import { redirect } from "next/navigation";
import { FolderArchive } from "lucide-react";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { apiGet } from "@/lib/api-client";
import { getAccessToken } from "@/lib/server-fetch";
import type { EvidenceBundle } from "@/lib/types";

import { EvidenceClient } from "./evidence-client";

/** Collect compliance evidence and download the stored bundles. */
export default async function EvidencePage() {
  const token = await getAccessToken();
  if (token === null) {
    redirect("/login");
  }

  let bundles: ReadonlyArray<EvidenceBundle> | null;
  try {
    const page = await apiGet<{ bundles: EvidenceBundle[] }>(
      "/v1/compliance/evidence/bundles",
      token,
    );
    bundles = page.bundles;
  } catch {
    bundles = null;
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-row items-center justify-between space-y-0">
          <div className="space-y-1.5">
            <CardTitle className="flex items-center gap-2">
              <FolderArchive className="h-4 w-4 text-accent" aria-hidden />
              Compliance evidence
            </CardTitle>
            <CardDescription>
              Collect what the platform holds as evidence for each control into one
              checksummed bundle an auditor can download.
            </CardDescription>
          </div>
          <Link
            href="/dashboard/compliance"
            className="text-xs text-muted-foreground hover:text-foreground"
          >
            All frameworks
          </Link>
        </CardHeader>
        <CardContent>
          <EvidenceClient bundles={bundles} />
        </CardContent>
      </Card>
    </div>
  );
}
