import { getDb, getSetting, setSetting } from "./db";
import type { RetentionRunRecord } from "./types";

declare global {
  var __labwatchLastRetentionCheckMs: number | undefined;
}

export function getRetentionConfig() {
  const rawDays = Number(getSetting("retention_days", "30"));
  const retentionDays =
    Number.isFinite(rawDays) && rawDays >= 1 ? Math.min(Math.round(rawDays), 3650) : 30;
  const autoEnabled = getSetting("retention_auto_enabled", "true") === "true";
  const lastRun = getSetting("retention_last_run", "");
  return { retentionDays, autoEnabled, lastRun };
}

export function runRetentionPurge(
  daysOverride?: number,
  triggerSource: "manual" | "scheduled" = "manual"
): RetentionRunRecord {
  const db = getDb();
  const cfg = getRetentionConfig();
  const retentionDays =
    typeof daysOverride === "number" && Number.isFinite(daysOverride) && daysOverride >= 1
      ? Math.min(Math.round(daysOverride), 3650)
      : cfg.retentionDays;

  const cutoffIso = new Date(Date.now() - retentionDays * 86_400_000).toISOString();
  const nowIso = new Date().toISOString();

  let deletedSecurity = 0;
  let deletedSsh = 0;
  let deletedUfw = 0;
  let deletedDeliveries = 0;
  let runId = 0;

  const tx = db.transaction(() => {
    deletedSecurity = db
      .prepare(`DELETE FROM security_events WHERE timestamp < ?`)
      .run(cutoffIso).changes;
    deletedSsh = db
      .prepare(`DELETE FROM ssh_events WHERE timestamp < ?`)
      .run(cutoffIso).changes;
    deletedUfw = db
      .prepare(`DELETE FROM ufw_events WHERE timestamp < ?`)
      .run(cutoffIso).changes;
    deletedDeliveries = db
      .prepare(`DELETE FROM webhook_deliveries WHERE created_at < ?`)
      .run(cutoffIso).changes;

    const info = db
      .prepare(`
        INSERT INTO retention_runs
          (ran_at, retention_days, deleted_security_events, deleted_ssh_events, deleted_ufw_events, deleted_webhook_deliveries, trigger_source)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        nowIso,
        retentionDays,
        deletedSecurity,
        deletedSsh,
        deletedUfw,
        deletedDeliveries,
        triggerSource
      );
    runId = Number(info.lastInsertRowid);
    setSetting("retention_last_run", nowIso);
  });

  tx();

  return {
    id: runId,
    ran_at: nowIso,
    retention_days: retentionDays,
    deleted_security_events: deletedSecurity,
    deleted_ssh_events: deletedSsh,
    deleted_ufw_events: deletedUfw,
    deleted_webhook_deliveries: deletedDeliveries,
    trigger_source: triggerSource,
  };
}

export function maybeRunScheduledRetention(): RetentionRunRecord | null {
  const nowMs = Date.now();
  const lastCheck = globalThis.__labwatchLastRetentionCheckMs ?? 0;
  if (nowMs - lastCheck < 60 * 60_000) {
    return null;
  }
  globalThis.__labwatchLastRetentionCheckMs = nowMs;

  const cfg = getRetentionConfig();
  if (!cfg.autoEnabled) return null;

  const lastRunMs = cfg.lastRun ? new Date(cfg.lastRun).getTime() : 0;
  if (!Number.isNaN(lastRunMs) && nowMs - lastRunMs < 6 * 60 * 60_000) {
    return null;
  }

  return runRetentionPurge(cfg.retentionDays, "scheduled");
}
