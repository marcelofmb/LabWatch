import { NextResponse } from "next/server";
import { requireApiAuth } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { checkRateLimit, escapeSqlLike, getClientIdentifier, safeApiError } from "@/lib/http-security";
import { getServiceName } from "@/lib/services";
import type { UfwEventRecord } from "@/lib/types";

export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("read", getClientIdentifier(request), 240, 60_000);
  if (!rl.allowed) return rl.response;

  try {
    const db = getDb();
    const { searchParams } = new URL(request.url);
    const actionRaw = (searchParams.get("action") || "All").trim().toUpperCase().slice(0, 16);
    const protocolRaw = (searchParams.get("protocol") || "All").trim().toUpperCase().slice(0, 16);
    const host = (searchParams.get("host") || "All").trim().slice(0, 128);
    const search = (searchParams.get("search") || "").trim().slice(0, 128);
    const rawLimit = Number(searchParams.get("limit") || "150");
    const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Math.round(rawLimit), 1), 300) : 150;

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

    const hasAction = actionRaw === "BLOCK" || actionRaw === "ALLOW";
    const hasProtocol = protocolRaw === "TCP" || protocolRaw === "UDP";
    const hasHost = Boolean(host && host !== "All");
    const hasSearch = Boolean(search);
    const like = `%${escapeSqlLike(search)}%`;

    const events = db
      .prepare(
        `SELECT * FROM ufw_events
         WHERE (? = 0 OR action = ?)
           AND (? = 0 OR UPPER(protocol) = ?)
           AND (? = 0 OR hostname = ?)
           AND (? = 0 OR (
             hostname LIKE ? ESCAPE '\\'
             OR source_ip LIKE ? ESCAPE '\\'
             OR CAST(dest_port AS TEXT) LIKE ? ESCAPE '\\'
             OR interface_in LIKE ? ESCAPE '\\'
             OR raw_log LIKE ? ESCAPE '\\'
           ))
         ORDER BY timestamp DESC, id DESC
         LIMIT ?`
      )
      .all(
        hasAction ? 1 : 0,
        actionRaw,
        hasProtocol ? 1 : 0,
        protocolRaw,
        hasHost ? 1 : 0,
        host,
        hasSearch ? 1 : 0,
        like,
        like,
        like,
        like,
        like,
        limit
      ) as UfwEventRecord[];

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
  } catch (err) {
    return safeApiError(err);
  }
}
