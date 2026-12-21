import { NextResponse } from "next/server";
import { requireApiAuth } from "@/lib/auth";
import {
  checkRateLimit,
  getClientIdentifier,
  INGEST_MAX_BYTES,
  readJsonWithLimit,
  safeApiError,
} from "@/lib/http-security";
import { ingestPayload } from "@/lib/ingest";
import { evaluateRules } from "@/lib/rules-engine";
import { maybeRunScheduledRetention } from "@/lib/retention";
import { IngestPayloadSchema } from "@/lib/validation";
import type { IngestPayload } from "@/lib/types";

export const dynamic = "force-dynamic";

export async function POST(request: Request) {
  const auth = requireApiAuth(request, {
    allowCollectorKey: true,
    allowSessionCookie: true,
  });
  if (!auth.ok) return auth.response;

  const clientIp = getClientIdentifier(request);
  const rl = checkRateLimit("ingest", clientIp, 120, 60_000);
  if (!rl.allowed) return rl.response;

  const parsedJson = await readJsonWithLimit(request, INGEST_MAX_BYTES);
  if (!parsedJson.ok) return parsedJson.response;

  const validated = IngestPayloadSchema.safeParse(parsedJson.data);
  if (!validated.success) {
    return NextResponse.json(
      {
        error: "Validation failed",
        issues: validated.error.issues.slice(0, 5).map((i) => ({
          path: i.path.join("."),
          message: i.message,
        })),
      },
      { status: 400 }
    );
  }

  try {
    const payload = validated.data as IngestPayload;
    const result = ingestPayload(payload);
    let rulesTriggered = 0;
    try {
      const ruleEval = await evaluateRules(payload.hostname);
      rulesTriggered = ruleEval.triggered.length;
    } catch {
      // Never fail ingestion if rule webhook evaluation encounters an external error
    }
    try {
      maybeRunScheduledRetention();
    } catch {
      // Never fail ingestion on scheduled retention maintenance
    }
    return NextResponse.json({ ...result, rulesTriggered }, { status: 200 });
  } catch (err) {
    return safeApiError(err, 500, "Failed to process telemetry payload");
  }
}
