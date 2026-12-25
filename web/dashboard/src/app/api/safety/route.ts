import { NextResponse, type NextRequest } from "next/server";

import { apiDelete, apiGet } from "@/lib/api-client";
import { proxy } from "@/lib/api-proxy";

const PATH = "/v1/safety/kill-switch";

/** Kill-switch state of the caller's tenant. */
export async function GET(): Promise<NextResponse> {
  return proxy((token) => apiGet<unknown>(PATH, token));
}

/** Ask for the release, or confirm somebody else's request. */
export async function DELETE(req: NextRequest): Promise<NextResponse> {
  const body: { reason?: unknown } | null = await req.json().catch(() => null);
  const reason = typeof body?.reason === "string" ? body.reason.trim() : "";
  if (reason.length < 4) {
    return NextResponse.json(
      { error: { code: "BAD_REQUEST", message: "reason must be at least 4 characters" } },
      { status: 400 },
    );
  }
  return proxy(async (token) => {
    await apiDelete(PATH, token, { reason });
    return apiGet<unknown>(PATH, token);
  });
}
