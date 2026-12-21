import crypto from "node:crypto";
import type Database from "better-sqlite3";

function isoAgo(minutesAgo: number): string {
  return new Date(Date.now() - minutesAgo * 60_000).toISOString();
}

export function seedDatabase(db: Database.Database): void {
  const insertHost = db.prepare(`
    INSERT OR REPLACE INTO hosts (hostname, ip_address, os_info, status, last_seen)
    VALUES (?, ?, ?, ?, ?)
  `);

  const hosts = [
    ["pve-node01", "192.168.1.10", "Proxmox VE 8.3 / Debian 12", "online", isoAgo(1)],
    ["docker-srv01", "192.168.1.20", "Ubuntu 24.04.1 LTS", "online", isoAgo(0.5)],
    ["pi-edge-gw", "192.168.1.2", "Debian 12 ARM64", "online", isoAgo(1.2)],
    ["nas-vault01", "192.168.1.30", "Ubuntu 24.04.1 LTS", "degraded", isoAgo(3)],
  ] as const;

  for (const h of hosts) {
    insertHost.run(...h);
  }

  // Deterministic pseudo-random helper so initial seed stays crisp and realistic
  let seed = 421337;
  const rand = () => {
    seed = (seed * 1664525 + 1013904223) % 4294967296;
    return seed / 4294967296;
  };
  const pick = <T,>(items: readonly T[]): T =>
    items[Math.floor(rand() * items.length)];

  const attackerIps = [
    "185.220.101.45",
    "45.155.205.93",
    "91.240.118.172",
    "193.142.146.35",
    "103.145.13.68",
    "167.94.138.42",
  ] as const;
  const invalidUsers = [
    "root",
    "ubuntu",
    "admin",
    "postgres",
    "git",
    "deploy",
    "oracle",
    "test",
  ] as const;
  const sshHosts = ["pve-node01", "docker-srv01", "pi-edge-gw", "nas-vault01"] as const;

  const insertSsh = db.prepare(`
    INSERT INTO ssh_events
      (timestamp, hostname, event_type, username, source_ip, port, auth_method, command, raw_log, severity)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  // ~130 failed/invalid SSH attempts over 24h with 2 brute-force bursts (~9h and ~2h ago)
  const sshHourCounts = [
    3, 2, 2, 1, 2, 3, 2, 4, 3, 2, 3, 5, 4, 6, 16, 11, 5, 4, 3, 6, 14, 19, 8, 5,
  ];
  let totalSshSeeded = 0;
  for (let hoursAgo = 23; hoursAgo >= 0; hoursAgo--) {
    const count = sshHourCounts[23 - hoursAgo] ?? 2;
    for (let i = 0; i < count; i++) {
      const minsAgo = hoursAgo * 60 + Math.floor(rand() * 58);
      const ts = isoAgo(minsAgo);
      const host = hoursAgo < 4 && rand() > 0.4 ? "pi-edge-gw" : pick(sshHosts);
      const ip =
        hoursAgo === 2 || hoursAgo === 9
          ? pick(attackerIps.slice(0, 3))
          : pick(attackerIps);
      const user = pick(invalidUsers);
      const isInvalid = rand() > 0.42;
      const srcPort = 32000 + Math.floor(rand() * 28000);
      const eventType = isInvalid ? "invalid_user" : "failed_password";
      const severity = user === "root" || user === "admin" ? "High" : "Medium";
      const rawLog = isInvalid
        ? `${host} sshd[${1200 + i}]: Invalid user ${user} from ${ip} port ${srcPort}`
        : `${host} sshd[${1200 + i}]: Failed password for ${user} from ${ip} port ${srcPort} ssh2`;
      insertSsh.run(
        ts,
        host,
        eventType,
        user,
        ip,
        srcPort,
        isInvalid ? "unknown" : "password",
        "",
        rawLog,
        severity
      );
      totalSshSeeded++;
    }
  }

  // Accepted SSH publickey logins & sudo escalations
  const adminSessions = [
    { mins: 18, host: "docker-srv01", user: "marcelo", ip: "192.168.1.50", cmd: "/usr/bin/docker compose up -d" },
    { mins: 95, host: "pi-edge-gw", user: "marcelo", ip: "192.168.1.50", cmd: "/usr/sbin/ufw reload" },
    { mins: 240, host: "pve-node01", user: "marcelo", ip: "192.168.1.50", cmd: "/usr/bin/apt upgrade -y" },
    { mins: 480, host: "nas-vault01", user: "marcelo", ip: "192.168.1.50", cmd: "/usr/sbin/zpool status -x" },
    { mins: 810, host: "docker-srv01", user: "marcelo", ip: "192.168.1.50", cmd: "/usr/bin/systemctl restart traefik" },
    { mins: 1120, host: "pve-node01", user: "marcelo", ip: "192.168.1.50", cmd: "/usr/sbin/qm list" },
  ];
  for (const s of adminSessions) {
    insertSsh.run(
      isoAgo(s.mins + 1),
      s.host,
      "accepted_publickey",
      s.user,
      s.ip,
      51200 + Math.floor(rand() * 1000),
      "publickey",
      "",
      `${s.host} sshd[4412]: Accepted publickey for ${s.user} from ${s.ip} port 51204 ssh2: ED25519 SHA256:LabKey9x`,
      "Healthy"
    );
    insertSsh.run(
      isoAgo(s.mins),
      s.host,
      "sudo_escalation",
      s.user,
      "local",
      0,
      "sudo",
      s.cmd,
      `${s.host} sudo: ${s.user} : TTY=pts/0 ; USER=root ; COMMAND=${s.cmd}`,
      "Medium"
    );
  }

  // ~215 UFW events over 24h (mostly BLOCK + realistic ALLOW)
  const insertUfw = db.prepare(`
    INSERT INTO ufw_events
      (timestamp, hostname, action, interface_in, interface_out, source_ip, dest_ip, source_port, dest_port, protocol, raw_log)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const blockPorts = [
    { port: 22, proto: "TCP" },
    { port: 445, proto: "TCP" },
    { port: 3389, proto: "TCP" },
    { port: 2375, proto: "TCP" },
    { port: 5432, proto: "TCP" },
    { port: 6379, proto: "TCP" },
    { port: 8080, proto: "TCP" },
    { port: 23, proto: "TCP" },
    { port: 51820, proto: "UDP" },
  ] as const;
  const allowPorts = [
    { port: 443, proto: "TCP" },
    { port: 80, proto: "TCP" },
    { port: 53, proto: "UDP" },
    { port: 51820, proto: "UDP" },
  ] as const;
  const hostIpMap: Record<string, string> = {
    "pve-node01": "192.168.1.10",
    "docker-srv01": "192.168.1.20",
    "pi-edge-gw": "192.168.1.2",
    "nas-vault01": "192.168.1.30",
  };

  const ufwHourCounts = [
    5, 4, 4, 3, 4, 6, 5, 7, 6, 5, 6, 8, 9, 10, 18, 15, 9, 8, 7, 10, 17, 22, 13, 9,
  ];
  for (let hoursAgo = 23; hoursAgo >= 0; hoursAgo--) {
    const count = ufwHourCounts[23 - hoursAgo] ?? 6;
    for (let i = 0; i < count; i++) {
      const minsAgo = hoursAgo * 60 + Math.floor(rand() * 58);
      const ts = isoAgo(minsAgo);
      const host = rand() > 0.45 ? "pi-edge-gw" : pick(sshHosts);
      const isAllow = rand() < 0.16;
      const target = isAllow ? pick(allowPorts) : pick(blockPorts);
      const srcIp = isAllow
        ? `192.168.1.${50 + Math.floor(rand() * 30)}`
        : pick([...attackerIps, "141.98.10.22", "80.82.77.139", "194.26.135.88"]);
      const iface = target.port === 51820 ? "wg0" : "eth0";
      const spt = 20000 + Math.floor(rand() * 40000);
      const dstIp = hostIpMap[host];
      const action = isAllow ? "ALLOW" : "BLOCK";
      const rawLog = `${host} kernel: [UFW ${action}] IN=${iface} OUT= SRC=${srcIp} DST=${dstIp} PROTO=${target.proto} SPT=${spt} DPT=${target.port}`;
      insertUfw.run(ts, host, action, iface, "", srcIp, dstIp, spt, target.port, target.proto, rawLog);
    }
  }

  // Docker containers (10 total: 7 running, 2 restarting, 1 exited)
  const insertDocker = db.prepare(`
    INSERT OR REPLACE INTO docker_containers
      (hostname, container_id, name, image, status, state_detail, uptime_seconds, cpu_percent, mem_usage_mb, mem_limit_mb, ports_json, privileged, exposed_all_interfaces, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const containers = [
    ["docker-srv01", "a1f9c2e48b01", "homeassistant", "ghcr.io/home-assistant/home-assistant:2026.11", "running", "Up 6 days", 518400, 14.2, 642, 2048, ["0.0.0.0:8123->8123/tcp"], 1, 1],
    ["docker-srv01", "b2c8d3f59a02", "portainer-agent", "portainer/agent:2.21.4", "running", "Up 12 days", 1036800, 1.8, 78, 512, ["0.0.0.0:9001->9001/tcp"], 1, 1],
    ["docker-srv01", "c3d7e4a61b03", "traefik-proxy", "traefik:v3.2", "running", "Up 18 days", 1555200, 3.4, 145, 512, ["0.0.0.0:80->80/tcp", "0.0.0.0:443->443/tcp"], 0, 1],
    ["docker-srv01", "d4e6f5b72c04", "uptime-kuma", "louislam/uptime-kuma:1.23.15", "running", "Up 9 days", 777600, 2.6, 210, 1024, ["0.0.0.0:3001->3001/tcp"], 0, 1],
    ["docker-srv01", "e5f5a6c83d05", "postgres-main", "postgres:16-alpine", "running", "Up 18 days", 1555200, 4.9, 512, 2048, ["127.0.0.1:5432->5432/tcp"], 0, 0],
    ["docker-srv01", "f6a4b7d94e06", "grafana", "grafana/grafana:11.3.0", "running", "Up 14 days", 1209600, 2.1, 198, 1024, ["192.168.1.20:3000->3000/tcp"], 0, 0],
    ["pi-edge-gw", "17b3c8e05f07", "pihole-dns", "pihole/pihole:2026.02", "running", "Up 24 days", 2073600, 1.5, 92, 512, ["192.168.1.2:53->53/udp", "192.168.1.2:8080->80/tcp"], 0, 0],
    ["docker-srv01", "28c2d9f16a08", "paperless-worker", "ghcr.io/paperless-ngx/paperless-ngx:2.13", "restarting", "Restarting (1) 14 seconds ago", 0, 68.4, 890, 1024, ["127.0.0.1:8000->8000/tcp"], 0, 0],
    ["nas-vault01", "39d1e0a27b09", "redis-cache", "redis:7.4-alpine", "restarting", "Restarting (137) 42 seconds ago", 0, 11.7, 495, 512, ["127.0.0.1:6379->6379/tcp"], 0, 0],
    ["nas-vault01", "40e0f1b38c10", "watchtower-legacy", "containrrr/watchtower:1.7.1", "exited", "Exited (1) 3 hours ago", 0, 0, 0, 256, [], 0, 0],
  ] as const;

  const nowIso = isoAgo(0.5);
  for (const c of containers) {
    insertDocker.run(
      c[0],
      c[1],
      c[2],
      c[3],
      c[4],
      c[5],
      c[6],
      c[7],
      c[8],
      c[9],
      JSON.stringify(c[10]),
      c[11],
      c[12],
      nowIso
    );
  }

  // Port baselines (approved expected ports per host)
  const insertBaseline = db.prepare(`
    INSERT OR REPLACE INTO port_baselines (hostname, port, protocol, process_name, notes, approved_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `);
  const baselines = [
    ["pve-node01", 22, "tcp", "sshd", "Admin SSH access (LAN only)"],
    ["pve-node01", 8006, "tcp", "pveproxy", "Proxmox VE web console"],
    ["docker-srv01", 22, "tcp", "sshd", "Admin SSH access"],
    ["docker-srv01", 80, "tcp", "traefik", "HTTP ingress redirect"],
    ["docker-srv01", 443, "tcp", "traefik", "HTTPS reverse proxy"],
    ["docker-srv01", 3000, "tcp", "grafana", "Observability UI"],
    ["docker-srv01", 5432, "tcp", "postgres", "Local PostgreSQL database"],
    ["pi-edge-gw", 22, "tcp", "sshd", "Edge gateway SSH"],
    ["pi-edge-gw", 53, "udp", "pihole-FTL", "Internal DNS resolver"],
    ["pi-edge-gw", 51820, "udp", "wireguard", "WireGuard VPN tunnel"],
    ["nas-vault01", 22, "tcp", "sshd", "NAS SSH management"],
    ["nas-vault01", 445, "tcp", "smbd", "Samba LAN file share"],
    ["nas-vault01", 2049, "tcp", "nfsd", "NFS export for Proxmox"],
  ] as const;

  const approvedTs = isoAgo(60 * 24 * 7);
  for (const b of baselines) {
    insertBaseline.run(b[0], b[1], b[2], b[3], b[4], approvedTs);
  }

  // Listening ports: 11 expected + 3 unexpected drift ports
  const insertPort = db.prepare(`
    INSERT OR REPLACE INTO listening_ports
      (hostname, protocol, bind_address, port, process_name, pid, first_seen, last_seen)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const listeningPorts = [
    // Expected (11)
    ["pve-node01", "tcp", "192.168.1.10", 22, "sshd", 912, isoAgo(4000)],
    ["pve-node01", "tcp", "0.0.0.0", 8006, "pveproxy", 1420, isoAgo(4000)],
    ["docker-srv01", "tcp", "192.168.1.20", 22, "sshd", 841, isoAgo(4000)],
    ["docker-srv01", "tcp", "0.0.0.0", 80, "traefik", 2201, isoAgo(4000)],
    ["docker-srv01", "tcp", "0.0.0.0", 443, "traefik", 2201, isoAgo(4000)],
    ["docker-srv01", "tcp", "192.168.1.20", 3000, "grafana", 2310, isoAgo(4000)],
    ["docker-srv01", "tcp", "127.0.0.1", 5432, "postgres", 2405, isoAgo(4000)],
    ["pi-edge-gw", "tcp", "192.168.1.2", 22, "sshd", 512, isoAgo(4000)],
    ["pi-edge-gw", "udp", "192.168.1.2", 53, "pihole-FTL", 704, isoAgo(4000)],
    ["pi-edge-gw", "udp", "0.0.0.0", 51820, "wireguard", 112, isoAgo(4000)],
    ["nas-vault01", "tcp", "192.168.1.30", 445, "smbd", 1108, isoAgo(4000)],
    // Unexpected (3 drift detections)
    ["docker-srv01", "tcp", "0.0.0.0", 2375, "dockerd", 1984, isoAgo(42)],
    ["nas-vault01", "tcp", "0.0.0.0", 9099, "python3", 4821, isoAgo(76)],
    ["pi-edge-gw", "tcp", "0.0.0.0", 8888, "ncat", 3190, isoAgo(19)],
  ] as const;

  for (const p of listeningPorts) {
    insertPort.run(p[0], p[1], p[2], p[3], p[4], p[5], p[6], isoAgo(1));
  }

  // Live Security Events feed (~35 rich, recent alerts across all severities & statuses)
  const insertEvent = db.prepare(`
    INSERT INTO security_events
      (timestamp, hostname, source_ip, category, event_type, summary, details, severity, status, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const securityEvents = [
    [isoAgo(4), "docker-srv01", "0.0.0.0", "Port Scan", "unexpected_port", "Unexpected open port 2375/tcp (dockerd) on 0.0.0.0", "Unencrypted Docker daemon TCP socket exposed outside approved baseline.", "Critical", "Open"],
    [isoAgo(8), "pi-edge-gw", "185.220.101.45", "SSH", "invalid_user", "SSH brute-force burst: invalid user 'root' from 185.220.101.45", "18 failed authentication attempts within 4 minutes targeting sshd.", "Critical", "Open"],
    [isoAgo(11), "docker-srv01", "", "Docker", "container_unhealthy", "Container paperless-worker is restarting (exit code 1)", "Memory limit pressure detected (890 / 1024 MB) before crash loop.", "High", "Open"],
    [isoAgo(14), "nas-vault01", "", "Docker", "container_unhealthy", "Container redis-cache is restarting (OOM killed)", "Exit code 137 on nas-vault01; check maxmemory eviction policy.", "High", "Open"],
    [isoAgo(19), "pi-edge-gw", "0.0.0.0", "Port Scan", "unexpected_port", "Unexpected open port 8888/tcp (ncat) on 0.0.0.0", "Listening socket not present in host baseline (pid 3190).", "Critical", "Open"],
    [isoAgo(22), "pi-edge-gw", "193.142.146.35", "Port Scan", "port_scan", "Multi-port scan blocked from 193.142.146.35 (5 ports)", "UFW dropped SYN packets targeting ports 22, 445, 2375, 3389, 5432 on eth0.", "High", "Open"],
    [isoAgo(26), "docker-srv01", "", "Docker", "privileged_container", "Container homeassistant running in privileged mode", "Bound to 0.0.0.0:8123->8123/tcp with full host device capabilities.", "High", "Acknowledged"],
    [isoAgo(31), "docker-srv01", "45.155.205.93", "SSH", "failed_password", "Failed SSH password for 'admin' from 45.155.205.93", "Repeated dictionary attempts against docker-srv01.", "High", "Open"],
    [isoAgo(38), "pi-edge-gw", "91.240.118.172", "UFW", "ufw_block", "UFW BLOCK TCP 2375 (Docker API) from 91.240.118.172", "Inbound connection dropped on interface eth0.", "High", "Open"],
    [isoAgo(45), "docker-srv01", "192.168.1.50", "SSH", "sudo_escalation", "Sudo command by marcelo: /usr/bin/docker compose up -d", "Interactive TTY session pts/0 elevated to root.", "Medium", "Acknowledged"],
    [isoAgo(52), "nas-vault01", "0.0.0.0", "Port Scan", "unexpected_port", "Unexpected open port 9099/tcp (python3) on 0.0.0.0", "New Python HTTP listener detected outside approved baseline.", "Critical", "Open"],
    [isoAgo(61), "docker-srv01", "", "Docker", "privileged_container", "Container portainer-agent running in privileged mode", "Exposed on 0.0.0.0:9001->9001/tcp; consider binding to LAN IP.", "High", "Acknowledged"],
    [isoAgo(74), "pve-node01", "103.145.13.68", "SSH", "invalid_user", "Invalid SSH user 'postgres' from 103.145.13.68", "Connection closed by preauth on port 22.", "Medium", "Open"],
    [isoAgo(86), "pi-edge-gw", "141.98.10.22", "UFW", "ufw_block", "UFW BLOCK TCP 445 (SMB) from 141.98.10.22", "Blocked external SMB probe on eth0.", "Medium", "Open"],
    [isoAgo(95), "pi-edge-gw", "192.168.1.50", "SSH", "accepted_publickey", "Accepted publickey SSH login for marcelo from 192.168.1.50", "ED25519 key verified on pi-edge-gw.", "Healthy", "Resolved"],
    [isoAgo(96), "pi-edge-gw", "192.168.1.50", "SSH", "sudo_escalation", "Sudo command by marcelo: /usr/sbin/ufw reload", "Firewall rules reloaded by administrator.", "Medium", "Resolved"],
    [isoAgo(118), "docker-srv01", "167.94.138.42", "UFW", "ufw_block", "UFW BLOCK TCP 3389 (RDP) from 167.94.138.42", "Automated scanner probe dropped on eth0.", "Low", "Open"],
    [isoAgo(134), "nas-vault01", "", "Docker", "container_exited", "Container watchtower-legacy exited unexpectedly (code 1)", "Deprecated container left stopped on nas-vault01.", "Medium", "Acknowledged"],
    [isoAgo(148), "docker-srv01", "", "Docker", "exposed_all_interfaces", "Container traefik-proxy bound to 0.0.0.0 (80, 443)", "Expected edge ingress proxy listening on all interfaces.", "Low", "Resolved"],
    [isoAgo(162), "pve-node01", "80.82.77.139", "UFW", "ufw_block", "UFW BLOCK TCP 23 (Telnet) from 80.82.77.139", "Blocked legacy Telnet scan on eth0.", "Low", "Resolved"],
    [isoAgo(180), "docker-srv01", "185.220.101.45", "SSH", "failed_password", "Failed SSH password for 'ubuntu' from 185.220.101.45", "Part of automated credential stuffing sweep.", "High", "Open"],
    [isoAgo(198), "pi-edge-gw", "194.26.135.88", "UFW", "ufw_block", "UFW BLOCK TCP 6379 (Redis) from 194.26.135.88", "Unauthorized Redis probe blocked at perimeter.", "Medium", "Open"],
    [isoAgo(215), "docker-srv01", "", "Docker", "exposed_all_interfaces", "Container uptime-kuma exposed on 0.0.0.0:3001->3001/tcp", "Accessible from all interfaces; verify LAN firewall rule.", "Medium", "Acknowledged"],
    [isoAgo(240), "pve-node01", "192.168.1.50", "SSH", "sudo_escalation", "Sudo command by marcelo: /usr/bin/apt upgrade -y", "Routine security patching on Proxmox host.", "Low", "Resolved"],
    [isoAgo(275), "nas-vault01", "45.155.205.93", "SSH", "invalid_user", "Invalid SSH user 'deploy' from 45.155.205.93", "Rejected non-existent account login attempt.", "Medium", "Resolved"],
    [isoAgo(310), "pi-edge-gw", "193.142.146.35", "UFW", "ufw_block", "UFW BLOCK TCP 5432 (PostgreSQL) from 193.142.146.35", "Dropped unsolicited PostgreSQL connection attempt.", "Medium", "Resolved"],
    [isoAgo(360), "docker-srv01", "192.168.1.50", "SSH", "accepted_publickey", "Accepted publickey SSH login for marcelo from 192.168.1.50", "Routine key-based authentication.", "Healthy", "Resolved"],
    [isoAgo(420), "pi-edge-gw", "91.240.118.172", "Port Scan", "port_scan", "SYN scan detected from 91.240.118.172 across 4 ports", "Targeted ports 22, 80, 443, 8080 on pi-edge-gw.", "High", "Resolved"],
    [isoAgo(480), "nas-vault01", "192.168.1.50", "SSH", "sudo_escalation", "Sudo command by marcelo: /usr/sbin/zpool status -x", "Storage pool integrity check executed.", "Healthy", "Resolved"],
    [isoAgo(540), "pve-node01", "103.145.13.68", "SSH", "failed_password", "Failed SSH password for 'root' from 103.145.13.68", "Root password auth disabled; rejected.", "High", "Resolved"],
    [isoAgo(615), "pi-edge-gw", "167.94.138.42", "UFW", "ufw_block", "UFW BLOCK UDP 51820 (WireGuard) from 167.94.138.42", "Unauthenticated handshake attempt dropped on wg0.", "Low", "Acknowledged"],
    [isoAgo(690), "docker-srv01", "185.220.101.45", "UFW", "ufw_block", "UFW BLOCK TCP 22 (SSH) from 185.220.101.45", "Rate-limited source blocked by UFW.", "Medium", "Resolved"],
    [isoAgo(780), "pve-node01", "192.168.1.50", "SSH", "accepted_publickey", "Accepted publickey SSH login for marcelo from 192.168.1.50", "Proxmox host maintenance session.", "Healthy", "Resolved"],
    [isoAgo(860), "nas-vault01", "141.98.10.22", "UFW", "ufw_block", "UFW BLOCK TCP 8080 (HTTP-Alt) from 141.98.10.22", "Dropped proxy discovery probe on eth0.", "Low", "Resolved"],
    [isoAgo(940), "pi-edge-gw", "194.26.135.88", "SSH", "invalid_user", "Invalid SSH user 'oracle' from 194.26.135.88", `Part of ${totalSshSeeded}-event 24h SSH baseline dataset.`, "Medium", "Resolved"],
  ] as const;

  for (const e of securityEvents) {
    insertEvent.run(e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7], e[8], e[0]);
  }
}

export function seedV2Defaults(db: Database.Database): void {
  const existingWebhooks = (
    db.prepare(`SELECT COUNT(*) AS cnt FROM webhooks`).get() as { cnt: number }
  ).cnt;

  let discordId: number | null = null;
  let slackId: number | null = null;

  if (existingWebhooks === 0) {
    const insertWebhook = db.prepare(`
      INSERT INTO webhooks (name, provider, url, enabled, secret_header, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    const discordRes = insertWebhook.run(
      "Discord #sec-alerts",
      "discord",
      "https://discord.com/api/webhooks/1234567890/sample-labwatch-token",
      0,
      "",
      isoAgo(60 * 24 * 5)
    );
    discordId = Number(discordRes.lastInsertRowid);

    const slackRes = insertWebhook.run(
      "Slack #homelab-siem",
      "slack",
      "https://hooks.slack.com/services/T00000000/B00000000/sample-token",
      0,
      "",
      isoAgo(60 * 24 * 4)
    );
    slackId = Number(slackRes.lastInsertRowid);
  }

  const existingRules = (
    db.prepare(`SELECT COUNT(*) AS cnt FROM detection_rules`).get() as { cnt: number }
  ).cnt;

  let sshRuleId: number | null = null;
  let portRuleId: number | null = null;
  let dockerRuleId: number | null = null;
  let ufwRuleId: number | null = null;

  if (existingRules === 0) {
    const insertRule = db.prepare(`
      INSERT INTO detection_rules
        (name, description, rule_type, enabled, threshold, window_minutes, severity, webhook_id, cooldown_minutes, last_triggered_at, trigger_count, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    sshRuleId = Number(
      insertRule.run(
        "SSH Brute-Force Burst",
        "Triggers when a single external IP records more than threshold failed SSH logins within the time window.",
        "ssh_threshold",
        1,
        5,
        2,
        "Critical",
        discordId,
        10,
        isoAgo(18),
        4,
        isoAgo(60 * 24 * 5)
      ).lastInsertRowid
    );

    portRuleId = Number(
      insertRule.run(
        "Unexpected Open Port Drift",
        "Triggers when listening sockets appear outside a host's approved port baseline.",
        "unexpected_port",
        1,
        1,
        5,
        "Critical",
        discordId,
        15,
        isoAgo(42),
        3,
        isoAgo(60 * 24 * 5)
      ).lastInsertRowid
    );

    dockerRuleId = Number(
      insertRule.run(
        "Docker Container Restart Loop",
        "Triggers when a host reports restarting, exited, or dead containers meeting the threshold.",
        "container_restart_loop",
        1,
        2,
        10,
        "High",
        slackId,
        15,
        isoAgo(11),
        2,
        isoAgo(60 * 24 * 4)
      ).lastInsertRowid
    );

    ufwRuleId = Number(
      insertRule.run(
        "UFW Perimeter Drop Flood",
        "Triggers when a single source IP accumulates heavy UFW BLOCK drops in a short window.",
        "ufw_threshold",
        1,
        15,
        5,
        "High",
        null,
        10,
        isoAgo(92),
        2,
        isoAgo(60 * 24 * 3)
      ).lastInsertRowid
    );
  }

  const existingDeliveries = (
    db.prepare(`SELECT COUNT(*) AS cnt FROM webhook_deliveries`).get() as { cnt: number }
  ).cnt;

  if (existingDeliveries === 0) {
    const insertDelivery = db.prepare(`
      INSERT INTO webhook_deliveries
        (webhook_id, webhook_name, provider, rule_id, rule_name, event_summary, severity, status, http_status, response_body, payload_json, is_test, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const deliveries = [
      [
        discordId,
        "Discord #sec-alerts",
        "discord",
        portRuleId,
        "Unexpected Open Port Drift",
        "[docker-srv01] Unexpected open port 2375/tcp (dockerd) on 0.0.0.0",
        "Critical",
        "delivered",
        204,
        "No Content",
        JSON.stringify({ embeds: [{ title: "LabWatch Critical Alert", description: "Unexpected open port 2375/tcp (dockerd) on docker-srv01", color: 15680580 }] }),
        0,
        isoAgo(42),
      ],
      [
        discordId,
        "Discord #sec-alerts",
        "discord",
        sshRuleId,
        "SSH Brute-Force Burst",
        "[pi-edge-gw] 7 failed SSH attempts from 185.220.101.45 in 2m",
        "Critical",
        "delivered",
        204,
        "No Content",
        JSON.stringify({ embeds: [{ title: "LabWatch Critical Alert", description: "SSH brute-force burst from 185.220.101.45 targeting pi-edge-gw", color: 15680580 }] }),
        0,
        isoAgo(18),
      ],
      [
        slackId,
        "Slack #homelab-siem",
        "slack",
        dockerRuleId,
        "Docker Container Restart Loop",
        "[docker-srv01] paperless-worker entered restarting state (exit 1)",
        "High",
        "delivered",
        200,
        "ok",
        JSON.stringify({ text: "[High] Docker Container Restart Loop on docker-srv01: paperless-worker restarting" }),
        0,
        isoAgo(11),
      ],
      [
        discordId,
        "Discord #sec-alerts",
        "discord",
        ufwRuleId,
        "UFW Perimeter Drop Flood",
        "[pi-edge-gw] 19 UFW BLOCK events from 193.142.146.35 in 5m",
        "High",
        "failed",
        429,
        '{"message":"You are being rate limited.","retry_after":1.42}',
        JSON.stringify({ embeds: [{ title: "LabWatch High Alert", description: "UFW drop flood from 193.142.146.35", color: 16347926 }] }),
        0,
        isoAgo(92),
      ],
      [
        slackId,
        "Slack #homelab-siem",
        "slack",
        null,
        "Manual Test",
        "Test alert dispatched from LabWatch Rules console",
        "Healthy",
        "delivered",
        200,
        "ok",
        JSON.stringify({ text: "[Test] LabWatch Slack webhook connectivity verified." }),
        1,
        isoAgo(180),
      ],
      [
        discordId,
        "Discord #sec-alerts",
        "discord",
        portRuleId,
        "Unexpected Open Port Drift",
        "[nas-vault01] Unexpected open port 9099/tcp (python3) on 0.0.0.0",
        "Critical",
        "delivered",
        204,
        "No Content",
        JSON.stringify({ embeds: [{ title: "LabWatch Critical Alert", description: "Unexpected port 9099/tcp on nas-vault01", color: 15680580 }] }),
        0,
        isoAgo(310),
      ],
    ] as const;

    for (const d of deliveries) {
      insertDelivery.run(...d);
    }
  }

  // Retention & API auth default settings
  const insertSettingIgnore = db.prepare(
    `INSERT OR IGNORE INTO app_settings (key, value) VALUES (?, ?)`
  );
  insertSettingIgnore.run("retention_days", "30");
  insertSettingIgnore.run("retention_auto_enabled", "true");
  insertSettingIgnore.run("retention_last_run", isoAgo(360));
  insertSettingIgnore.run("require_api_key", "true");

  // Historical retention run
  const existingRuns = (
    db.prepare(`SELECT COUNT(*) AS cnt FROM retention_runs`).get() as { cnt: number }
  ).cnt;
  if (existingRuns === 0) {
    db.prepare(`
      INSERT INTO retention_runs
        (ran_at, retention_days, deleted_security_events, deleted_ssh_events, deleted_ufw_events, deleted_webhook_deliveries, trigger_source)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(isoAgo(360), 30, 142, 864, 1205, 18, "scheduled");
  }

  // Sample active API key metadata (hash of placeholder seed token — not usable in plaintext)
  const existingKeys = (
    db.prepare(`SELECT COUNT(*) AS cnt FROM api_keys`).get() as { cnt: number }
  ).cnt;
  if (existingKeys === 0) {
    const placeholderHash = crypto
      .createHash("sha256")
      .update("labwatch-seed-fleet-key-placeholder-not-for-prod")
      .digest("hex");
    db.prepare(`
      INSERT INTO api_keys (name, key_prefix, key_hash, last_used_at, created_at, revoked)
      VALUES (?, ?, ?, ?, ?, 0)
    `).run(
      "Home Lab Fleet Collector",
      "lw_live_seed",
      placeholderHash,
      isoAgo(14),
      isoAgo(60 * 24 * 12)
    );
  }
}

