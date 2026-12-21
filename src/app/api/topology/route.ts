import { NextResponse } from "next/server";
import { requireApiAuth } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { checkRateLimit, getClientIdentifier, safeApiError } from "@/lib/http-security";
import { getServiceName } from "@/lib/services";
import type {
  DockerContainerRecord,
  HostRecord,
  ListeningPortRecord,
  SecurityEventRecord,
  Severity,
  TopologyAttackerNode,
  TopologyEdge,
  TopologyHostNode,
} from "@/lib/types";

export const dynamic = "force-dynamic";

const SEV_RANK: Record<Severity, number> = {
  Critical: 4,
  High: 3,
  Medium: 2,
  Low: 1,
  Healthy: 0,
};

function maxSeverity(a: Severity, b: Severity): Severity {
  return SEV_RANK[a] >= SEV_RANK[b] ? a : b;
}

export async function GET(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("read", getClientIdentifier(request), 240, 60_000);
  if (!rl.allowed) return rl.response;

  try {
    const db = getDb();
    const since24h = new Date(Date.now() - 24 * 60 * 60_000).toISOString();

  const rawHosts = db
    .prepare(`SELECT * FROM hosts ORDER BY hostname ASC`)
    .all() as HostRecord[];

  const rawContainers = db
    .prepare(`SELECT * FROM docker_containers ORDER BY hostname ASC, name ASC`)
    .all() as Array<{
    id: number;
    hostname: string;
    container_id: string;
    name: string;
    image: string;
    status: string;
    state_detail: string;
    uptime_seconds: number;
    cpu_percent: number;
    mem_usage_mb: number;
    mem_limit_mb: number;
    ports_json: string;
    privileged: number;
    exposed_all_interfaces: number;
    updated_at: string;
  }>;

  const containersByHost = new Map<string, DockerContainerRecord[]>();
  for (const c of rawContainers) {
    let ports: string[] = [];
    try {
      const parsed = JSON.parse(c.ports_json || "[]");
      if (Array.isArray(parsed)) ports = parsed.map(String);
    } catch {
      ports = [];
    }
    const rec: DockerContainerRecord = {
      id: c.id,
      hostname: c.hostname,
      container_id: c.container_id,
      name: c.name,
      image: c.image,
      status: c.status,
      state_detail: c.state_detail,
      uptime_seconds: c.uptime_seconds,
      cpu_percent: c.cpu_percent,
      mem_usage_mb: c.mem_usage_mb,
      mem_limit_mb: c.mem_limit_mb,
      ports,
      privileged: Boolean(c.privileged),
      exposed_all_interfaces: Boolean(c.exposed_all_interfaces),
      updated_at: c.updated_at,
    };
    const arr = containersByHost.get(c.hostname) ?? [];
    arr.push(rec);
    containersByHost.set(c.hostname, arr);
  }

  const rawPorts = db
    .prepare(`
      SELECT lp.*, pb.id AS baseline_id, pb.notes AS baseline_notes
      FROM listening_ports lp
      LEFT JOIN port_baselines pb
        ON pb.hostname = lp.hostname
       AND pb.port = lp.port
       AND LOWER(pb.protocol) = LOWER(lp.protocol)
      ORDER BY CASE WHEN pb.id IS NULL THEN 0 ELSE 1 END, lp.port ASC
    `)
    .all() as Array<{
    id: number;
    hostname: string;
    protocol: string;
    bind_address: string;
    port: number;
    process_name: string;
    pid: number;
    first_seen: string;
    last_seen: string;
    baseline_id: number | null;
    baseline_notes: string | null;
  }>;

  const portsByHost = new Map<string, ListeningPortRecord[]>();
  for (const p of rawPorts) {
    const rec: ListeningPortRecord = {
      id: p.id,
      hostname: p.hostname,
      protocol: p.protocol,
      bind_address: p.bind_address,
      port: p.port,
      process_name: p.process_name,
      pid: p.pid,
      first_seen: p.first_seen,
      last_seen: p.last_seen,
      expected: p.baseline_id !== null,
      baseline_id: p.baseline_id,
      baseline_notes: p.baseline_notes || "",
      service_name: getServiceName(p.port),
    };
    const arr = portsByHost.get(p.hostname) ?? [];
    arr.push(rec);
    portsByHost.set(p.hostname, arr);
  }

  const allRecentAlerts = db
    .prepare(`SELECT * FROM security_events ORDER BY timestamp DESC, id DESC LIMIT 250`)
    .all() as SecurityEventRecord[];

  const alertsByHost = new Map<string, SecurityEventRecord[]>();
  const alertsByIp = new Map<string, SecurityEventRecord[]>();
  for (const ev of allRecentAlerts) {
    const hArr = alertsByHost.get(ev.hostname) ?? [];
    if (hArr.length < 12) {
      hArr.push(ev);
      alertsByHost.set(ev.hostname, hArr);
    }
    if (ev.source_ip && ev.source_ip !== "0.0.0.0" && ev.source_ip !== "local") {
      const ipArr = alertsByIp.get(ev.source_ip) ?? [];
      if (ipArr.length < 10) {
        ipArr.push(ev);
        alertsByIp.set(ev.source_ip, ipArr);
      }
    }
  }

  // Aggregate external attacking IPs over 24h from ssh_events & ufw_events
  interface AggIp {
    ip: string;
    sshAttempts: number;
    ufwBlocks: number;
    users: Set<string>;
    ports: Set<number>;
    hostHits: Map<string, { ssh: number; ufw: number; lastSeen: string }>;
    lastSeen: string;
  }
  const ipMap = new Map<string, AggIp>();

  const ensureIp = (ip: string): AggIp => {
    let entry = ipMap.get(ip);
    if (!entry) {
      entry = {
        ip,
        sshAttempts: 0,
        ufwBlocks: 0,
        users: new Set<string>(),
        ports: new Set<number>(),
        hostHits: new Map(),
        lastSeen: "",
      };
      ipMap.set(ip, entry);
    }
    return entry;
  };

  const sshAttackRows = db
    .prepare(`
      SELECT source_ip, hostname, username, timestamp
      FROM ssh_events
      WHERE timestamp >= ?
        AND event_type IN ('failed_password', 'invalid_user')
        AND source_ip != '' AND source_ip != 'local'
    `)
    .all(since24h) as Array<{
    source_ip: string;
    hostname: string;
    username: string;
    timestamp: string;
  }>;

  for (const r of sshAttackRows) {
    const entry = ensureIp(r.source_ip);
    entry.sshAttempts++;
    if (r.username) entry.users.add(r.username);
    if (r.timestamp > entry.lastSeen) entry.lastSeen = r.timestamp;
    const h = entry.hostHits.get(r.hostname) ?? { ssh: 0, ufw: 0, lastSeen: r.timestamp };
    h.ssh++;
    if (r.timestamp > h.lastSeen) h.lastSeen = r.timestamp;
    entry.hostHits.set(r.hostname, h);
  }

  const ufwBlockRows = db
    .prepare(`
      SELECT source_ip, hostname, dest_port, timestamp
      FROM ufw_events
      WHERE timestamp >= ? AND action = 'BLOCK'
    `)
    .all(since24h) as Array<{
    source_ip: string;
    hostname: string;
    dest_port: number;
    timestamp: string;
  }>;

  for (const r of ufwBlockRows) {
    const entry = ensureIp(r.source_ip);
    entry.ufwBlocks++;
    if (r.dest_port > 0) entry.ports.add(r.dest_port);
    if (r.timestamp > entry.lastSeen) entry.lastSeen = r.timestamp;
    const h = entry.hostHits.get(r.hostname) ?? { ssh: 0, ufw: 0, lastSeen: r.timestamp };
    h.ufw++;
    if (r.timestamp > h.lastSeen) h.lastSeen = r.timestamp;
    entry.hostHits.set(r.hostname, h);
  }

  const attackHitsByHost = new Map<string, number>();
  const attackers: TopologyAttackerNode[] = Array.from(ipMap.values())
    .sort((a, b) => b.sshAttempts + b.ufwBlocks - (a.sshAttempts + a.ufwBlocks))
    .slice(0, 8)
    .map((agg) => {
      const totalHits = agg.sshAttempts + agg.ufwBlocks;
      let severity: Severity = "Medium";
      if (agg.sshAttempts >= 15 || totalHits >= 40) severity = "Critical";
      else if (agg.sshAttempts >= 6 || totalHits >= 20) severity = "High";
      else if (totalHits < 5) severity = "Low";

      const targetedHosts = Array.from(agg.hostHits.entries())
        .map(([hostname, stats]) => {
          const hits = stats.ssh + stats.ufw;
          attackHitsByHost.set(hostname, (attackHitsByHost.get(hostname) ?? 0) + hits);
          const categories: string[] = [];
          if (stats.ssh > 0) categories.push("SSH");
          if (stats.ufw > 0) categories.push("UFW");
          let edgeSev: Severity = "Low";
          if (stats.ssh >= 8 || hits >= 20) edgeSev = "Critical";
          else if (stats.ssh >= 3 || hits >= 10) edgeSev = "High";
          else if (hits >= 3) edgeSev = "Medium";
          return {
            hostname,
            hits,
            categories,
            severity: edgeSev,
            lastSeen: stats.lastSeen,
          };
        })
        .sort((a, b) => b.hits - a.hits);

      return {
        ip: agg.ip,
        sshAttempts: agg.sshAttempts,
        ufwBlocks: agg.ufwBlocks,
        totalHits,
        severity,
        targetedUsers: Array.from(agg.users).slice(0, 8),
        targetedPorts: Array.from(agg.ports).sort((a, b) => a - b).slice(0, 10),
        targetedHosts,
        recentAlerts: alertsByIp.get(agg.ip) ?? [],
        lastSeen: agg.lastSeen,
      };
    });

  const hosts: TopologyHostNode[] = rawHosts.map((h) => {
    const containers = containersByHost.get(h.hostname) ?? [];
    const ports = portsByHost.get(h.hostname) ?? [];
    const recentAlerts = alertsByHost.get(h.hostname) ?? [];
    const openAlertsCount = recentAlerts.filter((a) => a.status === "Open").length;
    const unexpectedPortsCount = ports.filter((p) => !p.expected).length;
    const unhealthyContainersCount = containers.filter((c) =>
      ["restarting", "exited", "dead"].includes(c.status)
    ).length;

    let sev: Severity = "Healthy";
    if (unexpectedPortsCount > 0) sev = "Critical";
    else if (unhealthyContainersCount > 0 || containers.some((c) => c.privileged)) {
      sev = "High";
    } else if (containers.some((c) => c.exposed_all_interfaces) || h.status === "degraded") {
      sev = "Medium";
    }
    for (const a of recentAlerts.slice(0, 5)) {
      if (a.status === "Open") sev = maxSeverity(sev, a.severity);
    }

    return {
      ...h,
      containers,
      ports,
      recentAlerts,
      openAlertsCount,
      unexpectedPortsCount,
      unhealthyContainersCount,
      attackHits24h: attackHitsByHost.get(h.hostname) ?? 0,
      severity: sev,
    };
  });

  const edges: TopologyEdge[] = [];
  const hostSet = new Set(hosts.map((h) => h.hostname));

  for (const att of attackers) {
    for (const th of att.targetedHosts) {
      if (!hostSet.has(th.hostname)) continue;
      edges.push({
        id: `attack:${att.ip}->${th.hostname}`,
        from: `ip:${att.ip}`,
        to: `host:${th.hostname}`,
        kind: "attack",
        severity: th.severity,
        label: `${th.categories.join("/")} · ${th.hits}`,
        weight: th.hits,
      });
    }
  }

  let exposedContainers = 0;
  for (const h of hosts) {
    for (const c of h.containers) {
      const flagged =
        c.privileged ||
        c.exposed_all_interfaces ||
        ["restarting", "exited", "dead"].includes(c.status);
      if (!flagged) continue;
      exposedContainers++;
      let sev: Severity = "Low";
      if (c.status === "dead") sev = "Critical";
      else if (c.status === "restarting" || c.privileged) sev = "High";
      else if (c.status === "exited" || c.exposed_all_interfaces) sev = "Medium";

      edges.push({
        id: `container:${h.hostname}:${c.container_id}`,
        from: `host:${h.hostname}`,
        to: `container:${h.hostname}:${c.container_id}`,
        kind: "container",
        severity: sev,
        label: c.privileged
          ? "privileged"
          : ["restarting", "exited", "dead"].includes(c.status)
            ? c.status
            : "0.0.0.0",
        weight: c.privileged || c.status === "restarting" ? 3 : 1,
      });
    }
  }

    return NextResponse.json({
      hosts,
      attackers,
      edges,
      summary: {
        totalHosts: hosts.length,
        degradedHosts: hosts.filter((h) => h.status !== "online").length,
        activeAttackers: attackers.length,
        exposedContainers,
        totalAttackEdges: edges.filter((e) => e.kind === "attack").length,
      },
    });
  } catch (err) {
    return safeApiError(err, 500, "Failed to load topology data");
  }
}
