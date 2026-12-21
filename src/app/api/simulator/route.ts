import { NextResponse } from "next/server";
import { requireApiAuth } from "@/lib/auth";
import { getSetting, setSetting } from "@/lib/db";
import {
  checkRateLimit,
  DEFAULT_ADMIN_MAX_BYTES,
  getClientIdentifier,
  readJsonWithLimit,
  safeApiError,
} from "@/lib/http-security";
import { runSimulatorTick } from "@/lib/simulator";
import { evaluateRules } from "@/lib/rules-engine";
import { SimulatorPostSchema } from "@/lib/validation";

export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("read", getClientIdentifier(request), 240, 60_000);
  if (!rl.allowed) return rl.response;

  try {
    const enabled = getSetting("simulator_enabled", "false") === "true";
    return NextResponse.json({ enabled });
  } catch (err) {
    return safeApiError(err, 500, "Failed to read simulator state");
  }
}

export async function POST(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("admin", getClientIdentifier(request), 60, 60_000);
  if (!rl.allowed) return rl.response;

  const rawBody = await readJsonWithLimit(request, DEFAULT_ADMIN_MAX_BYTES);
  if (!rawBody.ok) return rawBody.response;

  const parsed = SimulatorPostSchema.safeParse(rawBody.data);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid simulator payload", details: parsed.error.issues.slice(0, 5) },
      { status: 400 }
    );
  }

  try {
    const body = parsed.data;
    let enabled = getSetting("simulator_enabled", "false") === "true";
    if (typeof body.enabled === "boolean") {
      enabled = body.enabled;
      setSetting("simulator_enabled", enabled ? "true" : "false");
    }

    if (body.tick) {
      const result = runSimulatorTick();
      let rulesTriggered = 0;
      try {
        const ruleEval = await evaluateRules(result.hostname);
        rulesTriggered = ruleEval.triggered.length;
      } catch {
        // Ignore rule webhook errors during simulation tick
      }
      return NextResponse.json({ enabled, ticked: true, result, rulesTriggered });
    }

    return NextResponse.json({ enabled, ticked: false });
  } catch (err) {
    return safeApiError(err, 500, "Failed to update simulator state");
  }
}
