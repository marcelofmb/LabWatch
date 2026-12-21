import { NextResponse } from "next/server";
import { requireApiAuth } from "@/lib/auth";
import { getDb } from "@/lib/db";
import {
  checkRateLimit,
  DEFAULT_ADMIN_MAX_BYTES,
  escapeSqlLike,
  getClientIdentifier,
  readJsonWithLimit,
  safeApiError,
} from "@/lib/http-security";
import {
  listDetectionRules,
  listPublicWebhooks,
  mapDeliveryRow,
} from "@/lib/rules-engine";
import { RuleCreateSchema } from "@/lib/validation";

export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("read", getClientIdentifier(request), 240, 60_000);
  if (!rl.allowed) return rl.response;

  try {
    const db = getDb();
    const { searchParams } = new URL(request.url);
    const status = (searchParams.get("status") || "All").trim().toLowerCase().slice(0, 32);
    const provider = (searchParams.get("provider") || "All").trim().toLowerCase().slice(0, 32);
    const search = (searchParams.get("search") || "").trim().slice(0, 128);

    const rules = listDetectionRules();
    const webhooks = listPublicWebhooks();

    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (status === "delivered" || status === "failed" || status === "simulated") {
      clauses.push("status = ?");
      params.push(status);
    }
    if (provider === "discord" || provider === "slack" || provider === "generic") {
      clauses.push("provider = ?");
      params.push(provider);
    }
    if (search) {
      clauses.push(
        "(webhook_name LIKE ? ESCAPE '\\' OR rule_name LIKE ? ESCAPE '\\' OR event_summary LIKE ? ESCAPE '\\' OR response_body LIKE ? ESCAPE '\\')"
      );
      const like = `%${escapeSqlLike(search)}%`;
      params.push(like, like, like, like);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const deliveryRows = db
      .prepare(
        `SELECT * FROM webhook_deliveries ${whereSql} ORDER BY created_at DESC, id DESC LIMIT 100`
      )
      .all(...params) as Array<Parameters<typeof mapDeliveryRow>[0]>;

    const deliveries = deliveryRows.map(mapDeliveryRow);

    const allStats = db
      .prepare(
        `SELECT COUNT(*) AS total,
                SUM(CASE WHEN status IN ('delivered', 'simulated') THEN 1 ELSE 0 END) AS ok_cnt
         FROM webhook_deliveries`
      )
      .get() as { total: number; ok_cnt: number | null };

    const totalDeliveries = allStats.total || 0;
    const okDeliveries = allStats.ok_cnt || 0;
    const successRate =
      totalDeliveries > 0 ? Math.round((okDeliveries / totalDeliveries) * 100) : 100;

    return NextResponse.json({
      rules,
      webhooks,
      deliveries,
      summary: {
        activeRules: rules.filter((r) => r.enabled).length,
        totalRules: rules.length,
        totalTriggers: rules.reduce((acc, r) => acc + r.trigger_count, 0),
        configuredWebhooks: webhooks.length,
        enabledWebhooks: webhooks.filter((w) => w.enabled).length,
        totalDeliveries,
        successRate,
      },
    });
  } catch (err) {
    return safeApiError(err, 500, "Failed to load rules and deliveries");
  }
}

export async function POST(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("admin", getClientIdentifier(request), 60, 60_000);
  if (!rl.allowed) return rl.response;

  const rawBody = await readJsonWithLimit(request, DEFAULT_ADMIN_MAX_BYTES);
  if (!rawBody.ok) return rawBody.response;

  const parsed = RuleCreateSchema.safeParse(rawBody.data);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid rule payload", details: parsed.error.issues.slice(0, 5) },
      { status: 400 }
    );
  }

  try {
    const body = parsed.data;
    const db = getDb();
    if (body.webhook_id !== null && body.webhook_id !== undefined) {
      const whExists = db
        .prepare(`SELECT id FROM webhooks WHERE id = ?`)
        .get(body.webhook_id);
      if (!whExists) {
        return NextResponse.json({ error: "Referenced webhook not found" }, { status: 400 });
      }
    }

    const nowIso = new Date().toISOString();
    const info = db
      .prepare(`
        INSERT INTO detection_rules
          (name, description, rule_type, enabled, threshold, window_minutes, severity, webhook_id, cooldown_minutes, last_triggered_at, trigger_count, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?)
      `)
      .run(
        body.name,
        body.description,
        body.rule_type,
        body.enabled ? 1 : 0,
        body.threshold,
        body.window_minutes,
        body.severity,
        body.webhook_id ?? null,
        body.cooldown_minutes,
        nowIso
      );

    const created = listDetectionRules().find((r) => r.id === Number(info.lastInsertRowid));
    return NextResponse.json({ ok: true, rule: created }, { status: 201 });
  } catch (err) {
    return safeApiError(err, 500, "Failed to create rule");
  }
}
