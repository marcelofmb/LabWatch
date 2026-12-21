import { NextResponse } from "next/server";
import { requireApiAuth } from "@/lib/auth";
import { checkRateLimit, getClientIdentifier, safeApiError } from "@/lib/http-security";
import { evaluateRules } from "@/lib/rules-engine";

export const dynamic = "force-dynamic";

export async function POST(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("admin", getClientIdentifier(request), 30, 60_000);
  if (!rl.allowed) return rl.response;

  try {
    const result = await evaluateRules();
    return NextResponse.json({ ok: true, ...result });
  } catch (err) {
    return safeApiError(err, 500, "Failed to evaluate detection rules");
  }
}
