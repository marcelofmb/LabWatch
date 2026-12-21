import { NextResponse } from "next/server";
import { requireApiAuth } from "@/lib/auth";
import { getDb, getSetting } from "@/lib/db";
import { checkRateLimit, escapeSqlLike, getClientIdentifier, safeApiError } from "@/lib/http-security";
import type { HostRecord, HourlyTrafficPoint, SecurityEventRecord } from "@/lib/types";

export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("read", getClientIdentifier(request), 240, 60_000);
  if (!rl.allowed) return rl.response;

  try {
    const db = getDb();
    const { searchParams } = new URL(request.url);
    const category = (searchParams.get("category") || "").trim().slice(0, 32);
    const severity = (searchParams.get("severity") || "").trim().slice(0, 32);
    const status = (searchParams.get("status") || "").trim().slice(0, 32);
    const host = (searchParams.get("host") || "").trim().slice(0, 128);
    const search = (searchParams.get("search") || "").trim().slice(0, 128);
    const rawLimit = Number(searchParams.get("limit") || "60");
    const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Math.round(rawLimit), 1), 200) : 60;

    const since24h = new Date(Date.now() - 24 * 60 * 60_000).toISOString();

    const failedSsh24h = (
      db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM ssh_events
           WHERE timestamp >= ? AND event_type IN ('failed_password', 'invalid_user')`
        )
        .get(since24h) as { cnt: number }
    ).cnt;

    const ufwBlocked24h = (
      db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM ufw_events
           WHERE timestamp >= ? AND action = 'BLOCK'`
        )
        .get(since24h) as { cnt: number }
    ).cnt;

    const unhealthyContainers = (
      db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM docker_containers
           WHERE status IN ('restarting', 'exited', 'dead')`
        )
        .get() as { cnt: number }
    ).cnt;

    const unexpectedPorts = (
      db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM listening_ports lp
           LEFT JOIN port_baselines pb
             ON pb.hostname = lp.hostname AND pb.port = lp.port AND LOWER(pb.protocol) = LOWER(lp.protocol)
           WHERE pb.id IS NULL`
        )
        .get() as { cnt: number }
    ).cnt;

    const hosts = db
      .prepare(`SELECT * FROM hosts ORDER BY hostname ASC`)
      .all() as HostRecord[];

    const now = new Date();
    now.setUTCMinutes(0, 0, 0);
    const buckets = new Map<string, HourlyTrafficPoint>();
    for (let i = 23; i >= 0; i--) {
      const slot = new Date(now.getTime() - i * 60 * 60_000);
      const key = slot.toISOString().slice(0, 13);
      const hh = String(slot.getUTCHours()).padStart(2, "0");
      buckets.set(key, {
        hour: slot.toISOString(),
        label: `${hh}:00`,
        sshFailed: 0,
        ufwBlocked: 0,
      });
    }

    const sshRows = db
      .prepare(
        `SELECT substr(timestamp, 1, 13) AS bucket, COUNT(*) AS cnt
         FROM ssh_events
         WHERE timestamp >= ? AND event_type IN ('failed_password', 'invalid_user')
         GROUP BY bucket`
      )
      .all(since24h) as Array<{ bucket: string; cnt: number }>;

    for (const r of sshRows) {
      const entry = buckets.get(r.bucket);
      if (entry) entry.sshFailed = r.cnt;
    }

    const ufwRows = db
      .prepare(
        `SELECT substr(timestamp, 1, 13) AS bucket, COUNT(*) AS cnt
         FROM ufw_events
         WHERE timestamp >= ? AND action = 'BLOCK'
         GROUP BY bucket`
      )
      .all(since24h) as Array<{ bucket: string; cnt: number }>;

    for (const r of ufwRows) {
      const entry = buckets.get(r.bucket);
      if (entry) entry.ufwBlocked = r.cnt;
    }

    const hasCat = Boolean(category && category !== "All");
    const hasSev = Boolean(severity && severity !== "All");
    const hasStat = Boolean(status && status !== "All");
    const hasHost = Boolean(host && host !== "All");
    const hasSearch = Boolean(search);
    const like = `%${escapeSqlLike(search)}%`;

    const events = db
      .prepare(
        `SELECT * FROM security_events
         WHERE (? = 0 OR category = ?)
           AND (? = 0 OR severity = ?)
           AND (? = 0 OR status = ?)
           AND (? = 0 OR hostname = ?)
           AND (? = 0 OR (
             hostname LIKE ? ESCAPE '\\'
             OR source_ip LIKE ? ESCAPE '\\'
             OR summary LIKE ? ESCAPE '\\'
             OR details LIKE ? ESCAPE '\\'
             OR category LIKE ? ESCAPE '\\'
           ))
         ORDER BY timestamp DESC, id DESC
         LIMIT ?`
      )
      .all(
        hasCat ? 1 : 0,
        category,
        hasSev ? 1 : 0,
        severity,
        hasStat ? 1 : 0,
        status,
        hasHost ? 1 : 0,
        host,
        hasSearch ? 1 : 0,
        like,
        like,
        like,
        like,
        like,
        limit
      ) as SecurityEventRecord[];

    const simulatorEnabled = getSetting("simulator_enabled", "false") === "true";

    return NextResponse.json({
      kpis: {
        failedSsh24h,
        ufwBlocked24h,
        unhealthyContainers,
        unexpectedPorts,
      },
      hosts,
      timeseries: Array.from(buckets.values()),
      events,
      simulatorEnabled,
    });
  } catch (err) {
    return safeApiError(err);
  }
}
