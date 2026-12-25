import { redirect } from "next/navigation";

import { apiGet } from "@/lib/api-client";
import { getAccessToken } from "@/lib/server-fetch";
import type { BasApproval, Engagement, Page } from "@/lib/types";
import { ApprovalsClient } from "./approvals-client";

export default async function ApprovalsPage() {
  const token = await getAccessToken();
  if (token === null) {
    redirect("/login");
  }

  const [engagements, approvals] = await Promise.allSettled([
    apiGet<Page<Engagement>>("/v1/engagements?limit=200", token),
    apiGet<{ items: BasApproval[] }>("/v1/bas/approvals", token),
  ]);

  return (
    <ApprovalsClient
      engagements={engagements.status === "fulfilled" ? engagements.value.items : []}
      initialApprovals={approvals.status === "fulfilled" ? approvals.value.items : []}
      loadError={
        engagements.status === "rejected"
          ? "the engagement list could not be loaded."
          : approvals.status === "rejected"
            ? "recorded approvals could not be loaded."
            : null
      }
    />
  );
}
