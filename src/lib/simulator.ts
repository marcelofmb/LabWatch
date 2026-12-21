import { getDb } from "./db";
import { ingestPayload } from "./ingest";
import type {
  IngestDockerInput,
  IngestPortInput,
  IngestResult,
  IngestSshInput,
  IngestUfwInput,
} from "./types";

const LAB_HOSTS = [
  { hostname: "pve-node01", ip: "192.168.1.10", os: "Proxmox VE 8.3 / Debian 12" },
  { hostname: "docker-srv01", ip: "192.168.1.20", os: "Ubuntu 24.04.1 LTS" },
  { hostname: "pi-edge-gw", ip: "192.168.1.2", os: "Debian 12 ARM64" },
  { hostname: "nas-vault01", ip: "192.168.1.30", os: "Ubuntu 24.04.1 LTS" },
] as const;

const ATTACKER_IPS = [
  "185.220.101.45",
  "45.155.205.93",
  "91.240.118.172",
  "193.142.146.35",
  "103.145.13.68",
  "167.94.138.42",
  "141.98.10.22",
  "80.82.77.139",
] as const;

const INVALID_USERS = [
  "root",
  "admin",
  "ubuntu",
  "postgres",
  "git",
  "deploy",
  "pi",
  "oracle",
] as const;

const BLOCKED_TARGETS = [
  { port: 22, proto: "TCP" },
  { port: 445, proto: "TCP" },
  { port: 2375, proto: "TCP" },
  { port: 3389, proto: "TCP" },
  { port: 5432, proto: "TCP" },
  { port: 6379, proto: "TCP" },
  { port: 8080, proto: "TCP" },
  { port: 51820, proto: "UDP" },
] as const;

const EPHEMERAL_PORTS = [
  { port: 4444, proto: "tcp", proc: "ncat", bind: "0.0.0.0" },
  { port: 8443, proto: "tcp", proc: "node", bind: "0.0.0.0" },
  { port: 9200, proto: "tcp", proc: "java", bind: "0.0.0.0" },
] as const;

function pick<T>(arr: readonly T[]): T {
  return arr[Math.floor(Math.random() * arr.length)];
}

export function runSimulatorTick(): IngestResult {
  const host = pick(LAB_HOSTS);
  const nowIso = new Date().toISOString();
  const attacker = pick(ATTACKER_IPS);

  // 2–4 SSH brute-force / invalid user events + occasional sudo/accepted
  const sshCount = 2 + Math.floor(Math.random() * 3);
  const ssh: IngestSshInput[] = [];
  for (let i = 0; i < sshCount; i++) {
    const user = pick(INVALID_USERS);
    const isInvalid = Math.random() > 0.4;
    ssh.push({
      timestamp: nowIso,
      event_type: isInvalid ? "invalid_user" : "failed_password",
      username: user,
      source_ip: i === 0 ? attacker : pick(ATTACKER_IPS),
      port: 32000 + Math.floor(Math.random() * 28000),
      auth_method: isInvalid ? "unknown" : "password",
    });
  }
  if (Math.random() < 0.25) {
    ssh.push({
      timestamp: nowIso,
      event_type: Math.random() < 0.5 ? "accepted_publickey" : "sudo_escalation",
      username: "marcelo",
      source_ip: Math.random() < 0.5 ? "192.168.1.50" : "local",
      port: 51400,
      auth_method: "publickey",
      command: "/usr/bin/docker ps -a",
    });
  }

  // 3–6 UFW drops (occasionally multi-port scan from same attacker)
  const ufwCount = 3 + Math.floor(Math.random() * 4);
  const isScan = Math.random() < 0.35;
  const ufw: IngestUfwInput[] = [];
  for (let i = 0; i < ufwCount; i++) {
    const tgt = pick(BLOCKED_TARGETS);
    const srcIp = isScan ? attacker : pick(ATTACKER_IPS);
    ufw.push({
      timestamp: nowIso,
      action: i === ufwCount - 1 && Math.random() < 0.2 ? "ALLOW" : "BLOCK",
      interface_in: tgt.port === 51820 ? "wg0" : "eth0",
      source_ip: i === ufwCount - 1 && Math.random() < 0.2 ? "192.168.1.50" : srcIp,
      dest_ip: host.ip,
      source_port: 22000 + Math.floor(Math.random() * 40000),
      dest_port: tgt.port,
      protocol: tgt.proto,
    });
  }

  // ~35% of ticks update a Docker container's metrics or restart state
  const docker: IngestDockerInput[] = [];
  if (Math.random() < 0.35) {
    const db = getDb();
    const row = db
      .prepare(
        `SELECT hostname, container_id, name, image, status, state_detail, uptime_seconds,
                cpu_percent, mem_usage_mb, mem_limit_mb, ports_json, privileged
         FROM docker_containers ORDER BY RANDOM() LIMIT 1`
      )
      .get() as
      | {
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
        }
      | undefined;

    if (row && row.hostname === host.hostname) {
      const flipState = Math.random() < 0.4 && row.status !== "exited";
      const nextStatus = flipState
        ? row.status === "running"
          ? "restarting"
          : "running"
        : row.status;
      docker.push({
        container_id: row.container_id,
        name: row.name,
        image: row.image,
        status: nextStatus,
        state_detail:
          nextStatus === "restarting"
            ? "Restarting (1) just now"
            : nextStatus === "running"
              ? "Up 1 minute"
              : row.state_detail,
        uptime_seconds: nextStatus === "running" ? Math.max(60, row.uptime_seconds + 4) : 0,
        cpu_percent: Number((1 + Math.random() * 32).toFixed(1)),
        mem_usage_mb: Math.min(
          row.mem_limit_mb || 1024,
          Math.max(48, Math.round(row.mem_usage_mb + (Math.random() - 0.45) * 40))
        ),
        mem_limit_mb: row.mem_limit_mb,
        ports: JSON.parse(row.ports_json || "[]"),
        privileged: Boolean(row.privileged),
      });
    }
  }

  // ~15% of ticks emit an unexpected ephemeral listening port alert
  const ports: IngestPortInput[] = [];
  if (Math.random() < 0.15) {
    const chosen = pick(EPHEMERAL_PORTS);
    ports.push({
      protocol: chosen.proto,
      bind_address: chosen.bind,
      port: chosen.port,
      process_name: chosen.proc,
      pid: 3000 + Math.floor(Math.random() * 5000),
    });
  }

  return ingestPayload({
    hostname: host.hostname,
    ip_address: host.ip,
    os_info: host.os,
    full_snapshot: false,
    ssh,
    ufw,
    docker,
    ports,
  });
}
