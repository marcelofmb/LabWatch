import { NextResponse } from "next/server";
import { requireApiAuth } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { checkRateLimit, getClientIdentifier, safeApiError } from "@/lib/http-security";
import { getServiceName } from "@/lib/services";
import type { DockerContainerRecord, HostRecord, ListeningPortRecord } from "@/lib/types";

export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("read", getClientIdentifier(request), 240, 60_000);
  if (!rl.allowed) return rl.response;

  try {
    const db = getDb();
    const { searchParams } = new URL(request.url);
    const host = (searchParams.get("host") || "All").trim().slice(0, 128);
    const hasHost = Boolean(host && host !== "All");

    const rawContainers = db
      .prepare(
        `SELECT * FROM docker_containers
         WHERE (? = 0 OR hostname = ?)
         ORDER BY
           CASE status WHEN 'restarting' THEN 0 WHEN 'dead' THEN 1 WHEN 'exited' THEN 2 ELSE 3 END,
           privileged DESC,
           exposed_all_interfaces DESC,
           hostname ASC,
           name ASC`
      )
      .all(hasHost ? 1 : 0, host) as Array<{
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

    const containers: DockerContainerRecord[] = rawContainers.map((c) => {
      let ports: string[] = [];
      try {
        const parsed = JSON.parse(c.ports_json || "[]");
        if (Array.isArray(parsed)) ports = parsed.map(String);
      } catch {
        ports = [];
      }
      return {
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
    });

    const rawPorts = db
      .prepare(
        `SELECT lp.*,
                pb.id AS baseline_id,
                pb.notes AS baseline_notes
         FROM listening_ports lp
         LEFT JOIN port_baselines pb
           ON pb.hostname = lp.hostname
          AND pb.port = lp.port
          AND LOWER(pb.protocol) = LOWER(lp.protocol)
         WHERE (? = 0 OR lp.hostname = ?)
         ORDER BY
           CASE WHEN pb.id IS NULL THEN 0 ELSE 1 END,
           lp.hostname ASC,
           lp.port ASC`
      )
      .all(hasHost ? 1 : 0, host) as Array<{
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

    const ports: ListeningPortRecord[] = rawPorts.map((p) => ({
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
    }));

    const hosts = db
      .prepare(`SELECT * FROM hosts ORDER BY hostname ASC`)
      .all() as HostRecord[];

    const runningContainers = containers.filter((c) => c.status === "running").length;
    const unhealthyContainers = containers.filter((c) =>
      ["restarting", "exited", "dead"].includes(c.status)
    ).length;
    const riskyContainers = containers.filter(
      (c) => c.privileged || c.exposed_all_interfaces
    ).length;
    const unexpectedPorts = ports.filter((p) => !p.expected).length;

    return NextResponse.json({
      summary: {
        totalContainers: containers.length,
        runningContainers,
        unhealthyContainers,
        riskyContainers,
        totalPorts: ports.length,
        unexpectedPorts,
      },
      containers,
      ports,
      hosts,
    });
  } catch (err) {
    return safeApiError(err);
  }
}
