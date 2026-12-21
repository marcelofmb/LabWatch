import { NextResponse } from "next/server";
import { getDb } from "@/lib/db";
import type { SshEventRecord } from "@/lib/types";

export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const db = getDb();
  const { searchParams } = new URL(request.url);
  const type = (searchParams.get("type") || "All").trim();
  const host = (searchParams.get("host") || "All").trim();
  const search = (searchParams.get("search") || "").trim();
  const rawLimit = Number(searchParams.get("limit") || "120");
  const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(rawLimit, 1), 300) : 120;

  const since24h = new Date(Date.now() - 24 * 60 * 60_000).toISOString();

  const failedCount24h = (
    db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM ssh_events
         WHERE timestamp >= ? AND event_type IN ('failed_password', 'invalid_user')`
      )
      .get(since24h) as { cnt: number }
  ).cnt;

  const acceptedCount24h = (
    db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM ssh_events
         WHERE timestamp >= ? AND event_type IN ('accepted_publickey', 'accepted_password')`
      )
      .get(since24h) as { cnt: number }
  ).cnt;

  const invalidUserCount24h = (
    db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM ssh_events
         WHERE timestamp >= ? AND event_type = 'invalid_user'`
      )
      .get(since24h) as { cnt: number }
  ).cnt;

  const sudoCount24h = (
    db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM ssh_events
         WHERE timestamp >= ? AND event_type = 'sudo_escalation'`
      )
      .get(since24h) as { cnt: number }
  ).cnt;

  const uniqueAttackers24h = (
    db
      .prepare(
        `SELECT COUNT(DISTINCT source_ip) AS cnt FROM ssh_events
         WHERE timestamp >= ? AND event_type IN ('failed_password', 'invalid_user')
         AND source_ip != '' AND source_ip != 'local'`
      )
      .get(since24h) as { cnt: number }
  ).cnt;

  const topAttackersRaw = db
    .prepare(
      `SELECT source_ip,
              COUNT(*) AS attempts,
              GROUP_CONCAT(DISTINCT username) AS usernames_csv,
              GROUP_CONCAT(DISTINCT hostname) AS hosts_csv,
              MAX(timestamp) AS last_seen
       FROM ssh_events
       WHERE timestamp >= ?
         AND event_type IN ('failed_password', 'invalid_user')
         AND source_ip != '' AND source_ip != 'local'
       GROUP BY source_ip
       ORDER BY attempts DESC, last_seen DESC
       LIMIT 10`
    )
    .all(since24h) as Array<{
    source_ip: string;
    attempts: number;
    usernames_csv: string | null;
    hosts_csv: string | null;
    last_seen: string;
  }>;

  const topAttackers = topAttackersRaw.map((row) => ({
    source_ip: row.source_ip,
    attempts: row.attempts,
    usernames: row.usernames_csv ? row.usernames_csv.split(",").filter(Boolean) : [],
    hosts: row.hosts_csv ? row.hosts_csv.split(",").filter(Boolean) : [],
    last_seen: row.last_seen,
  }));

  const topInvalidUsers = db
    .prepare(
      `SELECT username, COUNT(*) AS attempts
       FROM ssh_events
       WHERE timestamp >= ? AND event_type IN ('failed_password', 'invalid_user')
       GROUP BY username
       ORDER BY attempts DESC
       LIMIT 8`
    )
    .all(since24h) as Array<{ username: string; attempts: number }>;

  const clauses: string[] = [];
  const params: Array<string | number> = [];

  if (type === "failed") {
    clauses.push("event_type IN ('failed_password', 'invalid_user')");
  } else if (type === "invalid_user") {
    clauses.push("event_type = 'invalid_user'");
  } else if (type === "accepted") {
    clauses.push("event_type IN ('accepted_publickey', 'accepted_password')");
  } else if (type === "sudo") {
    clauses.push("event_type = 'sudo_escalation'");
  }

  if (host && host !== "All") {
    clauses.push("hostname = ?");
    params.push(host);
  }

  if (search) {
    clauses.push(
      "(hostname LIKE ? OR username LIKE ? OR source_ip LIKE ? OR command LIKE ? OR raw_log LIKE ?)"
    );
    const like = `%${search}%`;
    params.push(like, like, like, like, like);
  }

  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  const events = db
    .prepare(`SELECT * FROM ssh_events ${whereSql} ORDER BY timestamp DESC, id DESC LIMIT ?`)
    .all(...params, limit) as SshEventRecord[];

  const hosts = (
    db.prepare(`SELECT hostname FROM hosts ORDER BY hostname ASC`).all() as Array<{
      hostname: string;
    }>
  ).map((h) => h.hostname);

  return NextResponse.json({
    summary: {
      failedCount24h,
      acceptedCount24h,
      invalidUserCount24h,
      sudoCount24h,
      uniqueAttackers24h,
    },
    topAttackers,
    topInvalidUsers,
    events,
    hosts,
  });
}
