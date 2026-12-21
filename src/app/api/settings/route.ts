import fs from "node:fs";
import path from "node:path";
import { NextResponse } from "next/server";
import { getMasterApiKey, requireApiAuth } from "@/lib/auth";
import { getDb, getSetting, setSetting } from "@/lib/db";
import {
  checkRateLimit,
  DEFAULT_ADMIN_MAX_BYTES,
  getClientIdentifier,
  readJsonWithLimit,
  safeApiError,
} from "@/lib/http-security";
import { getRetentionConfig } from "@/lib/retention";
import { getServiceName } from "@/lib/services";
import type { ApiKeyRecord, HostRecord, PortBaselineRecord, RetentionRunRecord } from "@/lib/types";
import { SettingsPatchSchema } from "@/lib/validation";

export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("read", getClientIdentifier(request), 240, 60_000);
  if (!rl.allowed) return rl.response;

  try {
    const db = getDb();
    const retention = getRetentionConfig();

    const dbPath =
      process.env.LABWATCH_DB_PATH ||
      path.join(process.cwd(), "data", "labwatch.db");
    let dbSizeBytes = 0;
    for (const suffix of ["", "-wal", "-shm"]) {
      try {
        dbSizeBytes += fs.statSync(dbPath + suffix).size;
      } catch {
        // Ignore missing wal/shm files
      }
    }

    const securityCount = (
      db.prepare(`SELECT COUNT(*) AS cnt FROM security_events`).get() as { cnt: number }
    ).cnt;
    const sshCount = (
      db.prepare(`SELECT COUNT(*) AS cnt FROM ssh_events`).get() as { cnt: number }
    ).cnt;
    const ufwCount = (
      db.prepare(`SELECT COUNT(*) AS cnt FROM ufw_events`).get() as { cnt: number }
    ).cnt;
    const deliveryCount = (
      db.prepare(`SELECT COUNT(*) AS cnt FROM webhook_deliveries`).get() as { cnt: number }
    ).cnt;

    const oldestRow = db
      .prepare(`SELECT MIN(timestamp) AS oldest FROM security_events`)
      .get() as { oldest: string | null };

    const history = db
      .prepare(`SELECT * FROM retention_runs ORDER BY ran_at DESC, id DESC LIMIT 15`)
      .all() as RetentionRunRecord[];

    const rawBaselines = db
      .prepare(`SELECT * FROM port_baselines ORDER BY hostname ASC, port ASC, protocol ASC`)
      .all() as PortBaselineRecord[];

    const portBaselines = rawBaselines.map((b) => ({
      ...b,
      service_name: getServiceName(b.port),
    }));

    const hosts = db
      .prepare(`SELECT * FROM hosts ORDER BY hostname ASC`)
      .all() as HostRecord[];

    const rawKeys = db
      .prepare(`SELECT id, name, key_prefix, last_used_at, created_at, revoked FROM api_keys ORDER BY revoked ASC, created_at DESC`)
      .all() as Array<{
      id: number;
      name: string;
      key_prefix: string;
      last_used_at: string | null;
      created_at: string;
      revoked: number;
    }>;

    const keys: ApiKeyRecord[] = rawKeys.map((k) => ({
      ...k,
      revoked: Boolean(k.revoked),
    }));

    const envKeyConfigured = getMasterApiKey() !== null;
    const requireApiKey = getSetting("require_api_key", "true") === "true";

    return NextResponse.json({
      retention: {
        retentionDays: retention.retentionDays,
        autoEnabled: retention.autoEnabled,
        lastRun: retention.lastRun,
        history,
        storageStats: {
          dbSizeBytes,
          securityEventsCount: securityCount,
          sshEventsCount: sshCount,
          ufwEventsCount: ufwCount,
          webhookDeliveriesCount: deliveryCount,
          oldestEventAt: oldestRow.oldest,
        },
      },
      portBaselines,
      hosts,
      apiAuth: {
        envKeyConfigured,
        requireApiKey,
        keys,
      },
    });
  } catch (err) {
    return safeApiError(err, 500, "Failed to load settings");
  }
}

export async function PATCH(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("admin", getClientIdentifier(request), 30, 60_000);
  if (!rl.allowed) return rl.response;

  const rawBody = await readJsonWithLimit(request, DEFAULT_ADMIN_MAX_BYTES);
  if (!rawBody.ok) return rawBody.response;

  const parsed = SettingsPatchSchema.safeParse(rawBody.data);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid settings payload", details: parsed.error.issues.slice(0, 5) },
      { status: 400 }
    );
  }

  try {
    const body = parsed.data;
    if (body.retentionDays !== undefined) {
      setSetting("retention_days", String(body.retentionDays));
    }

    if (typeof body.autoEnabled === "boolean") {
      setSetting("retention_auto_enabled", body.autoEnabled ? "true" : "false");
    }

    if (typeof body.requireApiKey === "boolean") {
      setSetting("require_api_key", body.requireApiKey ? "true" : "false");
    }

    return NextResponse.json({
      ok: true,
      retention: getRetentionConfig(),
      requireApiKey: getSetting("require_api_key", "true") === "true",
    });
  } catch (err) {
    return safeApiError(err, 500, "Failed to update settings");
  }
}
