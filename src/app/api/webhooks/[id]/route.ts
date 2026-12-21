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
import { WebhookPatchSchema } from "@/lib/validation";

export const dynamic = "force-dynamic";

export async function PATCH(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("admin", getClientIdentifier(request), 30, 60_000);
  if (!rl.allowed) return rl.response;

  const { id } = await context.params;
  const webhookId = Number(id);
  if (!Number.isInteger(webhookId) || webhookId <= 0) {
    return NextResponse.json({ error: "Invalid webhook ID" }, { status: 400 });
  }

  const rawBody = await readJsonWithLimit(request, DEFAULT_ADMIN_MAX_BYTES);
  if (!rawBody.ok) return rawBody.response;

  const parsed = WebhookPatchSchema.safeParse(rawBody.data);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid webhook update payload", details: parsed.error.issues.slice(0, 5) },
      { status: 400 }
    );
  }

  const body = parsed.data;
  if (body.url !== undefined) {
    const urlCheck = validateWebhookUrlStatic(body.url);
    if (!urlCheck.ok) {
      return NextResponse.json({ error: urlCheck.error }, { status: 400 });
    }
  }
  if (body.secret_header !== undefined) {
    const headerCheck = parseSafeSecretHeader(body.secret_header);
    if (!headerCheck.ok) {
      return NextResponse.json({ error: headerCheck.error }, { status: 400 });
    }
  }

  try {
    const db = getDb();
    const existing = db
      .prepare(`SELECT * FROM webhooks WHERE id = ?`)
      .get(webhookId) as Record<string, unknown> | undefined;

    if (!existing) {
      return NextResponse.json({ error: "Webhook not found" }, { status: 404 });
    }

    const nextName = body.name ?? String(existing.name);
    const nextProvider = body.provider ?? String(existing.provider);
    const nextUrl =
      body.url !== undefined
        ? new URL(body.url.trim()).toString()
        : String(existing.url);
    const nextEnabled =
      typeof body.enabled === "boolean"
        ? body.enabled
          ? 1
          : 0
        : Number(existing.enabled);
    const nextSecret =
      body.secret_header !== undefined
        ? body.secret_header
        : String(existing.secret_header || "");

    db.prepare(`
      UPDATE webhooks
      SET name = ?, provider = ?, url = ?, enabled = ?, secret_header = ?
      WHERE id = ?
    `).run(nextName, nextProvider, nextUrl, nextEnabled, nextSecret, webhookId);

    const updated = listPublicWebhooks().find((w) => w.id === webhookId);
    return NextResponse.json({ ok: true, webhook: updated });
  } catch (err) {
    return safeApiError(err, 500, "Failed to update webhook");
  }
}

export async function DELETE(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("admin", getClientIdentifier(request), 30, 60_000);
  if (!rl.allowed) return rl.response;

  const { id } = await context.params;
  const webhookId = Number(id);
  if (!Number.isInteger(webhookId) || webhookId <= 0) {
    return NextResponse.json({ error: "Invalid webhook ID" }, { status: 400 });
  }

  try {
    const db = getDb();
    const info = db.prepare(`DELETE FROM webhooks WHERE id = ?`).run(webhookId);
    if (info.changes === 0) {
      return NextResponse.json({ error: "Webhook not found" }, { status: 404 });
    }
    return NextResponse.json({ ok: true });
  } catch (err) {
    return safeApiError(err, 500, "Failed to delete webhook");
  }
}
