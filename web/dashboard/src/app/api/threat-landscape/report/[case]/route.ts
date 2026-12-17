import { NextResponse, type NextRequest } from "next/server";

import { auth } from "@/lib/auth";
import { apiGet, ApiError } from "@/lib/api-client";

/**
 * Browser proxy for `GET /v1/threat-landscape/cases/{id}/report`.
 *
 * Forwards the caller's session bearer token to sx-api and returns the
 * generated CISO recap report under the standard `{ data }` envelope. The
 * report is gated server-side by `finding:read` and the read is recorded in
 * the audit trail.
 */

interface RouteContext {
  params: Promise<{ case: string }>;
}

export async function GET(
  _req: NextRequest,
  ctx: RouteContext,
): Promise<NextResponse> {
  const session = await auth();
  if (session?.accessToken === undefined) {
    return NextResponse.json(
      { error: { code: "UNAUTHORIZED", message: "unauthorized" } },
      { status: 401 },
    );
  }

  const { case: rawCase } = await ctx.params;
  const caseId = rawCase.trim();
  // Case ids are snake_case ascii; reject anything else before it hits the API.
  if (!/^[a-z0-9_]{1,64}$/.test(caseId)) {
    return NextResponse.json(
      { error: { code: "BAD_REQUEST", message: "invalid case id" } },
      { status: 400 },
    );
  }

  try {
    const data = await apiGet<unknown>(
      `/v1/threat-landscape/cases/${caseId}/report`,
      session.accessToken,
    );
    return NextResponse.json({ data });
  } catch (err) {
    if (err instanceof ApiError) {
      return NextResponse.json(
        { error: { code: err.code, message: err.message, request_id: err.requestId } },
        { status: err.status },
      );
    }
    return NextResponse.json(
      { error: { code: "UPSTREAM_ERROR", message: "Upstream request failed" } },
      { status: 502 },
    );
  }
}
