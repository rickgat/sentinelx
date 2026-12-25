import { NextResponse } from "next/server";

import { apiPost } from "@/lib/api-client";
import { proxy } from "@/lib/api-proxy";

/** Proxy for `POST /v1/operator/missions/{id}/start` and `/stop`. */
export async function POST(
  _req: Request,
  { params }: { params: Promise<{ id: string; action: string }> },
): Promise<NextResponse> {
  const { id, action } = await params;
  if (action !== "start" && action !== "stop") {
    return NextResponse.json(
      { error: { code: "NOT_FOUND", message: "not found" } },
      { status: 404 },
    );
  }
  return proxy((token) =>
    apiPost<unknown>(
      `/v1/operator/missions/${encodeURIComponent(id)}/${action}`,
      {},
      token,
    ),
  );
}
