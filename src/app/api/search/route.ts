import { NextResponse } from "next/server";
import { requireApiAuth } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { checkRateLimit, getClientIdentifier, safeApiError } from "@/lib/http-security";
import type { CommandSearchResponse } from "@/lib/types";

export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("read", getClientIdentifier(request), 240, 60_000);
  if (!rl.allowed) return rl.response;

  try {
    const db = getDb();
    const since24h = new Date(Date.now() - 24 * 60 * 60_000).toISOString();

    const hosts = db
      .prepare(`SELECT hostname, ip_address, status, os_info FROM hosts ORDER BY hostname ASC`)
      .all() as CommandSearchResponse["hosts"];

    const ipStats = new Map<string, { ssh: number; ufw: number }>();

    const sshRows = db
      .prepare(`
        SELECT source_ip, COUNT(*) AS cnt
        FROM ssh_events
        WHERE timestamp >= ? AND event_type IN ('failed_password', 'invalid_user')
          AND source_ip != '' AND source_ip != 'local'
        GROUP BY source_ip
      `)
      .all(since24h) as Array<{ source_ip: string; cnt: number }>;

    for (const r of sshRows) {
      const cur = ipStats.get(r.source_ip) ?? { ssh: 0, ufw: 0 };
      cur.ssh += r.cnt;
      ipStats.set(r.source_ip, cur);
    }

    const ufwRows = db
      .prepare(`
        SELECT source_ip, COUNT(*) AS cnt
        FROM ufw_events
        WHERE timestamp >= ? AND action = 'BLOCK'
        GROUP BY source_ip
      `)
      .all(since24h) as Array<{ source_ip: string; cnt: number }>;

    for (const r of ufwRows) {
      const cur = ipStats.get(r.source_ip) ?? { ssh: 0, ufw: 0 };
      cur.ufw += r.cnt;
      ipStats.set(r.source_ip, cur);
    }

    const ips: CommandSearchResponse["ips"] = Array.from(ipStats.entries())
      .map(([ip, st]) => ({
        ip,
        sshAttempts: st.ssh,
        ufwBlocks: st.ufw,
        totalHits: st.ssh + st.ufw,
        primaryTarget: (st.ssh > 0 ? "ssh" : "firewall") as "ssh" | "firewall",
      }))
      .sort((a, b) => b.totalHits - a.totalHits)
      .slice(0, 15);

    const rawContainers = db
      .prepare(
        `SELECT container_id, name, hostname, status, privileged FROM docker_containers ORDER BY name ASC`
      )
      .all() as Array<{
      container_id: string;
      name: string;
      hostname: string;
      status: string;
      privileged: number;
    }>;

    const containers: CommandSearchResponse["containers"] = rawContainers.map((c) => ({
      ...c,
      privileged: Boolean(c.privileged),
    }));

    const rawRules = db
      .prepare(
        `SELECT id, name, rule_type, severity, enabled FROM detection_rules ORDER BY enabled DESC, name ASC`
      )
      .all() as Array<{
      id: number;
      name: string;
      rule_type: CommandSearchResponse["rules"][number]["rule_type"];
      severity: CommandSearchResponse["rules"][number]["severity"];
      enabled: number;
    }>;

    const rules: CommandSearchResponse["rules"] = rawRules.map((r) => ({
      ...r,
      enabled: Boolean(r.enabled),
    }));

    return NextResponse.json({ hosts, ips, containers, rules });
  } catch (err) {
    return safeApiError(err, 500, "Failed to run global search");
  }
}
