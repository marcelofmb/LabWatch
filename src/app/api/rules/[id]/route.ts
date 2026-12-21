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
import { listDetectionRules } from "@/lib/rules-engine";
import { RulePatchSchema } from "@/lib/validation";

export const dynamic = "force-dynamic";

export async function PATCH(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("admin", getClientIdentifier(request), 60, 60_000);
  if (!rl.allowed) return rl.response;

  const { id } = await context.params;
  const ruleId = Number(id);
  if (!Number.isInteger(ruleId) || ruleId <= 0) {
    return NextResponse.json({ error: "Invalid rule ID" }, { status: 400 });
  }

  const rawBody = await readJsonWithLimit(request, DEFAULT_ADMIN_MAX_BYTES);
  if (!rawBody.ok) return rawBody.response;

  const parsed = RulePatchSchema.safeParse(rawBody.data);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid rule update payload", details: parsed.error.issues.slice(0, 5) },
      { status: 400 }
    );
  }

  try {
    const body = parsed.data;
    const db = getDb();
    const existing = db
      .prepare(`SELECT * FROM detection_rules WHERE id = ?`)
      .get(ruleId) as Record<string, unknown> | undefined;

    if (!existing) {
      return NextResponse.json({ error: "Rule not found" }, { status: 404 });
    }

    if (body.webhook_id !== undefined && body.webhook_id !== null) {
      const whExists = db
        .prepare(`SELECT id FROM webhooks WHERE id = ?`)
        .get(body.webhook_id);
      if (!whExists) {
        return NextResponse.json({ error: "Referenced webhook not found" }, { status: 400 });
      }
    }

    const nextName = body.name ?? String(existing.name);
    const nextDesc = body.description ?? String(existing.description || "");
    const nextType = body.rule_type ?? String(existing.rule_type);
    const nextSeverity = body.severity ?? String(existing.severity);
    const nextEnabled =
      typeof body.enabled === "boolean"
        ? body.enabled
          ? 1
          : 0
        : Number(existing.enabled);
    const nextThreshold = body.threshold ?? Number(existing.threshold);
    const nextWindow = body.window_minutes ?? Number(existing.window_minutes);
    const nextCooldown = body.cooldown_minutes ?? Number(existing.cooldown_minutes);
    const nextWebhookId =
      body.webhook_id === undefined
        ? (existing.webhook_id as number | null)
        : body.webhook_id;

    db.prepare(`
      UPDATE detection_rules
      SET name = ?, description = ?, rule_type = ?, enabled = ?,
          threshold = ?, window_minutes = ?, severity = ?, webhook_id = ?, cooldown_minutes = ?
      WHERE id = ?
    `).run(
      nextName,
      nextDesc,
      nextType,
      nextEnabled,
      nextThreshold,
      nextWindow,
      nextSeverity,
      nextWebhookId,
      nextCooldown,
      ruleId
    );

    const updated = listDetectionRules().find((r) => r.id === ruleId);
    return NextResponse.json({ ok: true, rule: updated });
  } catch (err) {
    return safeApiError(err, 500, "Failed to update rule");
  }
}

export async function DELETE(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("admin", getClientIdentifier(request), 60, 60_000);
  if (!rl.allowed) return rl.response;

  const { id } = await context.params;
  const ruleId = Number(id);
  if (!Number.isInteger(ruleId) || ruleId <= 0) {
    return NextResponse.json({ error: "Invalid rule ID" }, { status: 400 });
  }

  try {
    const db = getDb();
    const info = db.prepare(`DELETE FROM detection_rules WHERE id = ?`).run(ruleId);
    if (info.changes === 0) {
      return NextResponse.json({ error: "Rule not found" }, { status: 404 });
    }
    return NextResponse.json({ ok: true });
  } catch (err) {
    return safeApiError(err, 500, "Failed to delete rule");
  }
}
