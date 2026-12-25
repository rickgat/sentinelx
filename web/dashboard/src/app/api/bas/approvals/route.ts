import { NextResponse, type NextRequest } from "next/server";

import { apiGet, apiPost } from "@/lib/api-client";
import { proxy } from "@/lib/api-proxy";
import type { BasApproval } from "@/lib/types";

/** Proxy for `GET /v1/bas/approvals`: every recorded approval of the tenant. */
export async function GET(): Promise<NextResponse> {
  return proxy((token) => apiGet<{ items: BasApproval[] }>("/v1/bas/approvals", token));
}

/**
 * Proxy for `POST /v1/bas/approvals`. sx-api records the signed-in user as
 * the approver, so no identity is accepted from the browser.
 */
export async function POST(req: NextRequest): Promise<NextResponse> {
  const body = (await req.json().catch(() => null)) as Record<string, unknown> | null;
  const { engagement_id, technique_id, reason } = body ?? {};
  if (
    typeof engagement_id !== "string" ||
    typeof technique_id !== "string" ||
    typeof reason !== "string"
  ) {
    return NextResponse.json(
      {
        error: {
          code: "BAD_REQUEST",
          message: "engagement_id, technique_id and reason are required",
        },
      },
      { status: 400 },
    );
  }
  return proxy((token) =>
    apiPost<BasApproval>("/v1/bas/approvals", { engagement_id, technique_id, reason }, token),
  );
}
