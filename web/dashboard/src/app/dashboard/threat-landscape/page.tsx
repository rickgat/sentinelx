import { redirect } from "next/navigation";
import { Radar } from "lucide-react";

import { apiGet } from "@/lib/api-client";
import { getAccessToken } from "@/lib/server-fetch";
import { auth } from "@/lib/auth";
import { hasPermission } from "@/lib/permissions";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

import {
  ThreatLandscapeClient,
  type ExposureReport,
  type ThreatCatalog,
} from "./threat-landscape-client";

/**
 * Threat Landscape.
 *
 * Reviews the attack cases organisations face today — with emphasis on
 * AI-accelerated attackers — explaining what is happening, the attacker's
 * process (MITRE ATT&CK / ATLAS) and our defenses mapped to SentinelX
 * modules, then scores this tenant's exposure from its own findings.
 *
 * Server-rendered: gated on `finding:read` (the same permission the API
 * enforces), fetches the catalog and the exposure report in parallel.
 * The catalog is required; the exposure report degrades to "unavailable".
 */
export default async function ThreatLandscapePage({
  searchParams,
}: {
  searchParams: Promise<{ case?: string }>;
}): Promise<React.JSX.Element> {
  const token = await getAccessToken();
  if (token === null) {
    redirect("/login");
  }

  const session = await auth();
  const permissions = session?.user.permissions ?? [];
  if (!hasPermission(permissions, "finding:read")) {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Radar className="h-4 w-4 text-accent" aria-hidden />
            Threat Landscape
          </CardTitle>
          <CardDescription>
            403 — you need the <code>finding:read</code> permission to review
            the threat landscape and your exposure to it.
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  const [catalogResult, exposureResult] = await Promise.allSettled([
    apiGet<ThreatCatalog>("/v1/threat-landscape/cases", token),
    apiGet<ExposureReport>("/v1/threat-landscape/exposure", token),
  ]);

  if (catalogResult.status === "rejected") {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Radar className="h-4 w-4 text-accent" aria-hidden />
            Threat Landscape
          </CardTitle>
          <CardDescription>
            The threat landscape catalog could not be loaded from the API.
            Check that sx-api is reachable and try again.
          </CardDescription>
        </CardHeader>
        <CardContent />
      </Card>
    );
  }

  const exposure =
    exposureResult.status === "fulfilled" ? exposureResult.value : null;
  const { case: initialCaseId } = await searchParams;

  return (
    <ThreatLandscapeClient
      catalog={catalogResult.value}
      exposure={exposure}
      initialCaseId={initialCaseId}
    />
  );
}
