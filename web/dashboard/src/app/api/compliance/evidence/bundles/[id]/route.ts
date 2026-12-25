import type { NextRequest, NextResponse } from "next/server";

import { apiGet } from "@/lib/api-client";
import { proxy } from "@/lib/api-proxy";

/** Proxy for `GET /v1/compliance/evidence/bundles/{id}/download`. */
export async function GET(
  _req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
): Promise<NextResponse> {
  const { id } = await params;
  return proxy((token) =>
    apiGet<{ filename: string; inline_payload: string }>(
      `/v1/compliance/evidence/bundles/${encodeURIComponent(id)}/download`,
      token,
    ),
  );
}
