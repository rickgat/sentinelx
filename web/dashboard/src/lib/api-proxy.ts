import { NextResponse } from "next/server";

import { ApiError } from "@/lib/api-client";
import { auth } from "@/lib/auth";

/**
 * Run `call` with the session's access token and answer in the sx-api
 * envelope: `{ data }`, or `{ error }` with the upstream status.
 */
export async function proxy<T>(call: (token: string) => Promise<T>): Promise<NextResponse> {
  const session = await auth();
  if (session?.accessToken === undefined) {
    return NextResponse.json(
      { error: { code: "UNAUTHORIZED", message: "unauthorized" } },
      { status: 401 },
    );
  }
  try {
    return NextResponse.json({ data: await call(session.accessToken) });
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
