import { redirect } from "next/navigation";

import { auth } from "@/lib/auth";
import { apiGet, apiGetAll } from "@/lib/api-client";
import { getAccessToken } from "@/lib/server-fetch";
import { hasPermission } from "@/lib/permissions";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { Engagement } from "@/lib/types";

import { OperatorClient, type Mission } from "./operator-client";

/**
 * AI test operator: state a goal and the outcomes you expect, review the
 * plan, start it, and read a verdict per expectation.
 */
export default async function OperatorPage(): Promise<React.JSX.Element> {
  const session = await auth();
  const token = await getAccessToken();
  if (session?.accessToken === undefined || token === null) {
    redirect("/login");
  }

  const permissions = session.user.permissions ?? [];
  if (!hasPermission(permissions, "pentest:read")) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>AI Operator</CardTitle>
          <CardDescription>
            You need the <code>pentest:read</code> permission to see test missions. Ask a workspace
            administrator to grant it.
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  const [missions, engagements] = await Promise.allSettled([
    apiGet<{ missions: Mission[] }>("/v1/operator/missions", token),
    apiGetAll<Engagement>("/v1/engagements", token),
  ]);
  const canRun = ["pentest:run", "copilot:use", "engagement:read"].every((p) =>
    hasPermission(permissions, p),
  );

  return (
    <OperatorClient
      initialMissions={missions.status === "fulfilled" ? missions.value.missions : []}
      loadFailed={missions.status === "rejected"}
      engagements={(engagements.status === "fulfilled" ? engagements.value : [])
        .filter((e) => e.status === "active" || e.status === "draft")
        .map(({ id, name, status }) => ({ id, name, status }))}
      canRun={canRun}
    />
  );
}
