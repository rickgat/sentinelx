import type { NextResponse } from "next/server";

import { apiPost } from "@/lib/api-client";
import { proxy } from "@/lib/api-proxy";
import type { EvidenceRun } from "@/lib/types";

/** Proxy for `POST /v1/compliance/evidence/collect` over the default period. */
export async function POST(): Promise<NextResponse> {
  return proxy((token) => apiPost<EvidenceRun>("/v1/compliance/evidence/collect", {}, token));
}
