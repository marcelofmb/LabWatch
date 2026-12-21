import { NextResponse } from "next/server";
import { requireApiAuth } from "@/lib/auth";
import { getDb } from "@/lib/db";
import {
  checkRateLimit,
  DEFAULT_ADMIN_MAX_BYTES,
  getClientIdentifier,
  readJsonWithLimit,
  safeApiError,
} from "@/lib/http-security";
import { dispatchWebhook, mapWebhookRow } from "@/lib/rules-engine";
import { WebhookTestSchema } from "@/lib/validation";

export const dynamic = "force-dynamic";

export async function POST(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("webhook-test", getClientIdentifier(request), 20, 60_000);
  if (!rl.allowed) return rl.response;

  const rawBody = await readJsonWithLimit(request, DEFAULT_ADMIN_MAX_BYTES);
  if (!rawBody.ok) return rawBody.response;

  const parsed = WebhookTestSchema.safeParse(rawBody.data);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Provide a valid registered webhookId", details: parsed.error.issues.slice(0, 5) },
      { status: 400 }
    );
  }

  try {
    const db = getDb();
    const row = db
      .prepare(`SELECT * FROM webhooks WHERE id = ?`)
      .get(parsed.data.webhookId) as Parameters<typeof mapWebhookRow>[0] | undefined;
    if (!row) {
      return NextResponse.json({ error: "Webhook not found" }, { status: 404 });
    }
    const wh = mapWebhookRow(row);

    const delivery = await dispatchWebhook(
      {
        id: wh.id,
        name: wh.name,
        provider: wh.provider,
        url: wh.url,
        secret_header: wh.secret_header,
      },
      {
        ruleId: null,
        ruleName: "Test Alert",
        hostname: "labwatch-server",
        summary: `Test notification sent to ${wh.name} from LabWatch Rules console.`,
        details: "Connectivity test payload. No active security incident occurred.",
        severity: "Healthy",
      },
      true
    );

    return NextResponse.json({ ok: true, delivery });
  } catch (err) {
    return safeApiError(err, 500, "Failed to dispatch test webhook");
  }
}
