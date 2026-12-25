import type { NextResponse } from "next/server";

import { apiGet } from "@/lib/api-client";
import { proxy } from "@/lib/api-proxy";

/** Proxy for `GET /v1/operator/missions/{id}`. */
export async function GET(
  _req: Request,
  { params }: { params: Promise<{ id: string }> },
): Promise<NextResponse> {
  const { id } = await params;
  return proxy((token) =>
    apiGet<unknown>(`/v1/operator/missions/${encodeURIComponent(id)}`, token),
  );
}
