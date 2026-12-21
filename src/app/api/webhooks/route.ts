import { NextResponse } from "next/server";
import { requireApiAuth } from "@/lib/auth";
import { getDb } from "@/lib/db";
import {
  checkRateLimit,
  DEFAULT_ADMIN_MAX_BYTES,
  getClientIdentifier,
  parseSafeSecretHeader,
  readJsonWithLimit,
  safeApiError,
  validateWebhookUrlStatic,
} from "@/lib/http-security";
import { listPublicWebhooks } from "@/lib/rules-engine";
import { WebhookCreateSchema } from "@/lib/validation";

export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("read", getClientIdentifier(request), 240, 60_000);
  if (!rl.allowed) return rl.response;

  try {
    return NextResponse.json({ webhooks: listPublicWebhooks() });
  } catch (err) {
    return safeApiError(err, 500, "Failed to load webhooks");
  }
}

export async function POST(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("admin", getClientIdentifier(request), 30, 60_000);
  if (!rl.allowed) return rl.response;

  const rawBody = await readJsonWithLimit(request, DEFAULT_ADMIN_MAX_BYTES);
  if (!rawBody.ok) return rawBody.response;

  const parsed = WebhookCreateSchema.safeParse(rawBody.data);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid webhook payload", details: parsed.error.issues.slice(0, 5) },
      { status: 400 }
    );
  }

  const body = parsed.data;
  const urlCheck = validateWebhookUrlStatic(body.url);
  if (!urlCheck.ok) {
    return NextResponse.json({ error: urlCheck.error }, { status: 400 });
  }

  const headerCheck = parseSafeSecretHeader(body.secret_header);
  if (!headerCheck.ok) {
    return NextResponse.json({ error: headerCheck.error }, { status: 400 });
  }

  try {
    const db = getDb();
    const nowIso = new Date().toISOString();
    const info = db
      .prepare(`
        INSERT INTO webhooks (name, provider, url, enabled, secret_header, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `)
      .run(
        body.name,
        body.provider,
        urlCheck.url.toString(),
        body.enabled ? 1 : 0,
        body.secret_header,
        nowIso
      );

    const created = listPublicWebhooks().find((w) => w.id === Number(info.lastInsertRowid));
    return NextResponse.json({ ok: true, webhook: created }, { status: 201 });
  } catch (err) {
    return safeApiError(err, 500, "Failed to create webhook");
  }
}
