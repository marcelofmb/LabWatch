import { NextResponse } from "next/server";
import { getDb, getSetting } from "@/lib/db";
import type { HostRecord, HourlyTrafficPoint, SecurityEventRecord } from "@/lib/types";

export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const db = getDb();
  const { searchParams } = new URL(request.url);
  const category = (searchParams.get("category") || "").trim();
  const severity = (searchParams.get("severity") || "").trim();
  const status = (searchParams.get("status") || "").trim();
  const host = (searchParams.get("host") || "").trim();
  const search = (searchParams.get("search") || "").trim();
  const rawLimit = Number(searchParams.get("limit") || "60");
  const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(rawLimit, 1), 200) : 60;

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

  // Build 24 zero-filled hourly UTC buckets ending at the current hour
  const now = new Date();
  now.setUTCMinutes(0, 0, 0);
  const buckets = new Map<string, HourlyTrafficPoint>();
  for (let i = 23; i >= 0; i--) {
    const slot = new Date(now.getTime() - i * 60 * 60_000);
    const key = slot.toISOString().slice(0, 13); // YYYY-MM-DDTHH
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

  // Filtered Live Security Event Feed
  const clauses: string[] = [];
  const params: Array<string | number> = [];

  if (category && category !== "All") {
    clauses.push("category = ?");
    params.push(category);
  }
  if (severity && severity !== "All") {
    clauses.push("severity = ?");
    params.push(severity);
  }
  if (status && status !== "All") {
    clauses.push("status = ?");
    params.push(status);
  }
  if (host && host !== "All") {
    clauses.push("hostname = ?");
    params.push(host);
  }
  if (search) {
    clauses.push(
      "(hostname LIKE ? OR source_ip LIKE ? OR summary LIKE ? OR details LIKE ? OR category LIKE ?)"
    );
    const like = `%${search}%`;
    params.push(like, like, like, like, like);
  }

  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  const events = db
    .prepare(
      `SELECT * FROM security_events ${whereSql} ORDER BY timestamp DESC, id DESC LIMIT ?`
    )
    .all(...params, limit) as SecurityEventRecord[];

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
}
