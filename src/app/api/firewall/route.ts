import { NextResponse } from "next/server";
import { getDb } from "@/lib/db";
import { getServiceName } from "@/lib/services";
import type { UfwEventRecord } from "@/lib/types";

export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const db = getDb();
  const { searchParams } = new URL(request.url);
  const action = (searchParams.get("action") || "All").trim().toUpperCase();
  const protocol = (searchParams.get("protocol") || "All").trim().toUpperCase();
  const host = (searchParams.get("host") || "All").trim();
  const search = (searchParams.get("search") || "").trim();
  const rawLimit = Number(searchParams.get("limit") || "150");
  const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(rawLimit, 1), 300) : 150;

  const since24h = new Date(Date.now() - 24 * 60 * 60_000).toISOString();

  const blocked24h = (
    db
      .prepare(`SELECT COUNT(*) AS cnt FROM ufw_events WHERE timestamp >= ? AND action = 'BLOCK'`)
      .get(since24h) as { cnt: number }
  ).cnt;

  const allowed24h = (
    db
      .prepare(`SELECT COUNT(*) AS cnt FROM ufw_events WHERE timestamp >= ? AND action = 'ALLOW'`)
      .get(since24h) as { cnt: number }
  ).cnt;

  const uniqueBlockedIps24h = (
    db
      .prepare(
        `SELECT COUNT(DISTINCT source_ip) AS cnt FROM ufw_events
         WHERE timestamp >= ? AND action = 'BLOCK'`
      )
      .get(since24h) as { cnt: number }
  ).cnt;

  const topPortsRaw = db
    .prepare(
      `SELECT dest_port, protocol, COUNT(*) AS count
       FROM ufw_events
       WHERE timestamp >= ? AND action = 'BLOCK' AND dest_port > 0
       GROUP BY dest_port, protocol
       ORDER BY count DESC
       LIMIT 8`
    )
    .all(since24h) as Array<{ dest_port: number; protocol: string; count: number }>;

  const topTargetedPorts = topPortsRaw.map((p) => ({
    dest_port: p.dest_port,
    protocol: p.protocol,
    count: p.count,
    service_name: getServiceName(p.dest_port),
  }));

  const topBlockedIpsRaw = db
    .prepare(
      `SELECT source_ip,
              COUNT(*) AS count,
              GROUP_CONCAT(DISTINCT dest_port) AS ports_csv,
              MAX(timestamp) AS last_seen
       FROM ufw_events
       WHERE timestamp >= ? AND action = 'BLOCK'
       GROUP BY source_ip
       ORDER BY count DESC, last_seen DESC
       LIMIT 8`
    )
    .all(since24h) as Array<{
    source_ip: string;
    count: number;
    ports_csv: string | null;
    last_seen: string;
  }>;

  const topBlockedIps = topBlockedIpsRaw.map((r) => ({
    source_ip: r.source_ip,
    count: r.count,
    ports: r.ports_csv
      ? r.ports_csv
          .split(",")
          .map((n) => Number(n))
          .filter((n) => Number.isFinite(n) && n > 0)
          .sort((a, b) => a - b)
      : [],
    last_seen: r.last_seen,
  }));

  const protocolBreakdown = db
    .prepare(
      `SELECT UPPER(protocol) AS protocol, action, COUNT(*) AS count
       FROM ufw_events
       WHERE timestamp >= ?
       GROUP BY UPPER(protocol), action`
    )
    .all(since24h) as Array<{ protocol: string; action: string; count: number }>;

  const clauses: string[] = [];
  const params: Array<string | number> = [];

  if (action === "BLOCK" || action === "ALLOW") {
    clauses.push("action = ?");
    params.push(action);
  }
  if (protocol === "TCP" || protocol === "UDP") {
    clauses.push("UPPER(protocol) = ?");
    params.push(protocol);
  }
  if (host && host !== "All") {
    clauses.push("hostname = ?");
    params.push(host);
  }
  if (search) {
    clauses.push(
      "(hostname LIKE ? OR source_ip LIKE ? OR CAST(dest_port AS TEXT) LIKE ? OR interface_in LIKE ? OR raw_log LIKE ?)"
    );
    const like = `%${search}%`;
    params.push(like, like, like, like, like);
  }

  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  const events = db
    .prepare(`SELECT * FROM ufw_events ${whereSql} ORDER BY timestamp DESC, id DESC LIMIT ?`)
    .all(...params, limit) as UfwEventRecord[];

  const hosts = (
    db.prepare(`SELECT hostname FROM hosts ORDER BY hostname ASC`).all() as Array<{
      hostname: string;
    }>
  ).map((h) => h.hostname);

  return NextResponse.json({
    summary: {
      blocked24h,
      allowed24h,
      uniqueBlockedIps24h,
      topTargetedPort: topTargetedPorts[0] ?? null,
    },
    topTargetedPorts,
    topBlockedIps,
    protocolBreakdown,
    events,
    hosts,
  });
}
