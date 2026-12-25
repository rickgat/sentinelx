import { NextResponse, type NextRequest } from "next/server";

import { apiGet, apiPost } from "@/lib/api-client";
import { proxy } from "@/lib/api-proxy";

/** Proxy for `/v1/operator/missions`. sx-api validates and authorises. */

export async function GET(): Promise<NextResponse> {
  return proxy((token) => apiGet<unknown>("/v1/operator/missions", token));
}

export async function POST(req: NextRequest): Promise<NextResponse> {
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json(
      { error: { code: "BAD_REQUEST", message: "invalid JSON body" } },
      { status: 400 },
    );
  }
  return proxy((token) => apiPost<unknown>("/v1/operator/missions", body, token));
}
