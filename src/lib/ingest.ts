import { getDb } from "./db";
import { sanitizeControlChars } from "./network";
import { getServiceName, isExposedAllInterfaces } from "./services";
import type {
  IngestDockerInput,
  IngestPayload,
  IngestPortInput,
  IngestResult,
  IngestSshInput,
  IngestUfwInput,
  Severity,
} from "./types";

function normalizeTs(input?: string): string {
  if (!input) return new Date().toISOString();
  const date = new Date(input);
  if (Number.isNaN(date.getTime())) return new Date().toISOString();
  return date.toISOString();
}

function validSeverity(val?: string, fallback: Severity = "Medium"): Severity {
  if (
    val === "Critical" ||
    val === "High" ||
    val === "Medium" ||
    val === "Low" ||
    val === "Healthy"
  ) {
    return val;
  }
  return fallback;
}

export function ingestPayload(payload: IngestPayload): IngestResult {
  const db = getDb();
  const hostname = sanitizeControlChars((payload.hostname || "").trim(), 128);
  if (!hostname) {
    throw new Error("hostname is required");
  }

  const nowIso = new Date().toISOString();
  const sshBatch: IngestSshInput[] = Array.isArray(payload.ssh)
    ? [...payload.ssh]
    : [];
  const ufwBatch: IngestUfwInput[] = Array.isArray(payload.ufw)
    ? [...payload.ufw]
    : [];
  const dockerBatch: IngestDockerInput[] = Array.isArray(payload.docker)
    ? [...payload.docker]
    : [];
  const portsBatch: IngestPortInput[] = Array.isArray(payload.ports)
    ? [...payload.ports]
    : [];

  if (payload.type && Array.isArray(payload.events)) {
    if (payload.type === "ssh") {
      sshBatch.push(...(payload.events as IngestSshInput[]));
    } else if (payload.type === "ufw") {
      ufwBatch.push(...(payload.events as IngestUfwInput[]));
    } else if (payload.type === "docker") {
      dockerBatch.push(...(payload.events as IngestDockerInput[]));
    } else if (payload.type === "ports") {
      portsBatch.push(...(payload.events as IngestPortInput[]));
    }
  }

  let hasDegradedSignal = false;
  let securityEventsCreated = 0;

  const insertSecurityEvent = db.prepare(`
    INSERT INTO security_events
      (timestamp, hostname, source_ip, category, event_type, summary, details, severity, status, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?)
  `);

  const insertSsh = db.prepare(`
    INSERT INTO ssh_events
      (timestamp, hostname, event_type, username, source_ip, port, auth_method, command, raw_log, severity)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const insertUfw = db.prepare(`
    INSERT INTO ufw_events
      (timestamp, hostname, action, interface_in, interface_out, source_ip, dest_ip, source_port, dest_port, protocol, raw_log)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const upsertDocker = db.prepare(`
    INSERT INTO docker_containers
      (hostname, container_id, name, image, status, state_detail, uptime_seconds, cpu_percent, mem_usage_mb, mem_limit_mb, ports_json, privileged, exposed_all_interfaces, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(hostname, container_id) DO UPDATE SET
      name = excluded.name,
      image = excluded.image,
      status = excluded.status,
      state_detail = excluded.state_detail,
      uptime_seconds = excluded.uptime_seconds,
      cpu_percent = excluded.cpu_percent,
      mem_usage_mb = excluded.mem_usage_mb,
      mem_limit_mb = excluded.mem_limit_mb,
      ports_json = excluded.ports_json,
      privileged = excluded.privileged,
      exposed_all_interfaces = excluded.exposed_all_interfaces,
      updated_at = excluded.updated_at
  `);

  const upsertPort = db.prepare(`
    INSERT INTO listening_ports
      (hostname, protocol, bind_address, port, process_name, pid, first_seen, last_seen)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(hostname, protocol, bind_address, port) DO UPDATE SET
      process_name = excluded.process_name,
      pid = excluded.pid,
      last_seen = excluded.last_seen
  `);

  const findBaseline = db.prepare(`
    SELECT id FROM port_baselines
    WHERE hostname = ? AND port = ? AND LOWER(protocol) = LOWER(?)
  `);

  const tx = db.transaction(() => {
    // 1. Upsert host first so metadata is preserved
    db.prepare(`
      INSERT INTO hosts (hostname, ip_address, os_info, status, last_seen)
      VALUES (?, ?, ?, 'online', ?)
      ON CONFLICT(hostname) DO UPDATE SET
        ip_address = CASE WHEN excluded.ip_address != 'unknown' THEN excluded.ip_address ELSE hosts.ip_address END,
        os_info = CASE WHEN excluded.os_info != 'Linux' THEN excluded.os_info ELSE hosts.os_info END,
        last_seen = excluded.last_seen
    `).run(
      hostname,
      sanitizeControlChars((payload.ip_address || "").trim(), 45) || "unknown",
      sanitizeControlChars((payload.os_info || "").trim(), 128) || "Linux",
      nowIso
    );

    // 2. SSH ingestion
    for (const ev of sshBatch) {
      const ts = normalizeTs(ev.timestamp);
      const eventType = ev.event_type || "failed_password";
      const username = sanitizeControlChars((ev.username || "unknown").trim(), 64) || "unknown";
      const sourceIp = sanitizeControlChars((ev.source_ip || "local").trim(), 45) || "local";
      const port = Number.isFinite(ev.port) ? Math.min(65535, Math.max(0, Math.round(Number(ev.port)))) : 22;
      const authMethod = sanitizeControlChars((ev.auth_method || "").trim(), 64);
      const command = sanitizeControlChars((ev.command || "").trim(), 512);

      let defaultSev: Severity = "Medium";
      if (eventType === "failed_password" || eventType === "invalid_user") {
        defaultSev =
          username === "root" || username === "admin" || username === "ubuntu"
            ? "High"
            : "Medium";
      } else if (eventType === "sudo_escalation") {
        defaultSev = "Medium";
      } else if (eventType === "accepted_password") {
        defaultSev = sourceIp.startsWith("192.168.") || sourceIp.startsWith("10.") ? "Low" : "High";
      } else if (eventType === "accepted_publickey") {
        defaultSev = "Healthy";
      }

      const severity = validSeverity(ev.severity, defaultSev);
      const rawLog = sanitizeControlChars(
        ev.raw_log ||
          (eventType === "sudo_escalation"
            ? `${hostname} sudo: ${username} : USER=root ; COMMAND=${command}`
            : `${hostname} sshd: ${eventType} for ${username} from ${sourceIp} port ${port}`),
        4096
      );

      insertSsh.run(
        ts,
        hostname,
        eventType,
        username,
        sourceIp,
        port,
        authMethod,
        command,
        rawLog,
        severity
      );

      let summary = "";
      let details = rawLog;
      if (eventType === "invalid_user") {
        summary = `Invalid SSH user '${username}' from ${sourceIp}`;
      } else if (eventType === "failed_password") {
        summary = `Failed SSH password for '${username}' from ${sourceIp}`;
      } else if (eventType === "sudo_escalation") {
        summary = `Sudo command by ${username}: ${command || "root shell"}`;
      } else if (eventType === "accepted_password") {
        summary = `Accepted password SSH login for '${username}' from ${sourceIp}`;
        details = `Password login on ${hostname}. ${rawLog}`;
      } else {
        summary = `Accepted publickey SSH login for '${username}' from ${sourceIp}`;
      }

      insertSecurityEvent.run(
        ts,
        hostname,
        sourceIp === "local" ? "" : sourceIp,
        "SSH",
        eventType,
        summary,
        details,
        severity,
        nowIso
      );
      securityEventsCreated++;
    }

    // 3. UFW ingestion
    const seenUfwPairs = new Set<string>();
    const batchPortsByIp = new Map<string, Set<number>>();
    const tenMinAgoIso = new Date(Date.now() - 10 * 60_000).toISOString();

    for (const ev of ufwBatch) {
      const ts = normalizeTs(ev.timestamp);
      const action = String(ev.action || "BLOCK").toUpperCase() === "ALLOW" ? "ALLOW" : "BLOCK";
      const sourceIp = sanitizeControlChars((ev.source_ip || "unknown").trim(), 45) || "unknown";
      const destPort = Number.isFinite(ev.dest_port) ? Math.min(65535, Math.max(0, Math.round(Number(ev.dest_port)))) : 0;
      const sourcePort = Number.isFinite(ev.source_port) ? Math.min(65535, Math.max(0, Math.round(Number(ev.source_port)))) : 0;
      const protocol = (ev.protocol || "TCP").toUpperCase() === "UDP" ? "UDP" : "TCP";
      const ifaceIn = sanitizeControlChars((ev.interface_in || "eth0").trim(), 32);
      const ifaceOut = sanitizeControlChars((ev.interface_out || "").trim(), 32);
      const destIp = sanitizeControlChars((ev.dest_ip || "").trim(), 45);
      const rawLog = sanitizeControlChars(
        ev.raw_log ||
          `${hostname} kernel: [UFW ${action}] IN=${ifaceIn} OUT=${ifaceOut} SRC=${sourceIp} DST=${destIp} PROTO=${protocol} SPT=${sourcePort} DPT=${destPort}`,
        4096
      );

      insertUfw.run(
        ts,
        hostname,
        action,
        ifaceIn,
        ifaceOut,
        sourceIp,
        destIp,
        sourcePort,
        destPort,
        protocol,
        rawLog
      );

      if (action === "BLOCK") {
        let portSet = batchPortsByIp.get(sourceIp);
        if (!portSet) {
          portSet = new Set<number>();
          batchPortsByIp.set(sourceIp, portSet);
        }
        if (destPort > 0) portSet.add(destPort);

        const dedupKey = `${sourceIp}:${destPort}:${protocol}`;
        if (!seenUfwPairs.has(dedupKey)) {
          seenUfwPairs.add(dedupKey);
          const svc = getServiceName(destPort);
          const highRiskPort = [22, 2375, 2376, 445, 3389, 5432, 6379, 4444].includes(
            destPort
          );
          insertSecurityEvent.run(
            ts,
            hostname,
            sourceIp,
            "UFW",
            "ufw_block",
            `UFW BLOCK ${protocol} ${destPort} (${svc}) from ${sourceIp}`,
            `Inbound packet dropped on ${ifaceIn || "eth0"}. ${rawLog}`,
            highRiskPort ? "High" : "Medium",
            nowIso
          );
          securityEventsCreated++;
        }
      }
    }

    // Detect multi-port scans across recent 10m window for IPs in this batch
    for (const [ip, ports] of batchPortsByIp.entries()) {
      const recentPortsRows = db
        .prepare(
          `SELECT DISTINCT dest_port FROM ufw_events
           WHERE source_ip = ? AND action = 'BLOCK' AND timestamp >= ?`
        )
        .all(ip, tenMinAgoIso) as Array<{ dest_port: number }>;
      const combined = new Set<number>(ports);
      for (const r of recentPortsRows) {
        if (r.dest_port > 0) combined.add(r.dest_port);
      }
      if (combined.size >= 3) {
        const sortedPorts = Array.from(combined).sort((a, b) => a - b);
        const alreadyAlerted = db
          .prepare(
            `SELECT id FROM security_events
             WHERE hostname = ? AND source_ip = ? AND event_type = 'port_scan'
             AND timestamp >= ? LIMIT 1`
          )
          .get(hostname, ip, tenMinAgoIso);
        if (!alreadyAlerted) {
          insertSecurityEvent.run(
            nowIso,
            hostname,
            ip,
            "Port Scan",
            "port_scan",
            `Multi-port scan blocked from ${ip} (${sortedPorts.length} ports)`,
            `UFW dropped probes targeting ports ${sortedPorts.join(", ")} within 10m.`,
            "High",
            nowIso
          );
          securityEventsCreated++;
        }
      }
    }

    // 4. Docker ingestion
    const seenContainerIds: string[] = [];
    for (const c of dockerBatch) {
      const cid = sanitizeControlChars(String(c.container_id || "").trim(), 64);
      const name = sanitizeControlChars(String(c.name || cid).trim(), 128);
      if (!cid || !name) continue;
      seenContainerIds.push(cid);

      const status = sanitizeControlChars(String(c.status || "unknown").toLowerCase(), 32);
      const ports = Array.isArray(c.ports)
        ? c.ports.slice(0, 64).map((p) => sanitizeControlChars(String(p), 128))
        : [];
      const privileged = c.privileged ? 1 : 0;
      const exposedAll = ports.some(
        (p) =>
          p.startsWith("0.0.0.0:") ||
          p.startsWith(":::") ||
          p.startsWith("[::]:") ||
          p.startsWith("*:")
      )
        ? 1
        : 0;
      const imageSafe = sanitizeControlChars(c.image || "unknown", 256);
      const detailSafe = sanitizeControlChars(c.state_detail || status, 128);

      upsertDocker.run(
        hostname,
        cid,
        name,
        imageSafe,
        status,
        detailSafe,
        Number.isFinite(c.uptime_seconds) ? Math.max(0, Number(c.uptime_seconds)) : 0,
        Number.isFinite(c.cpu_percent) ? Math.max(0, Number(c.cpu_percent)) : 0,
        Number.isFinite(c.mem_usage_mb) ? Math.max(0, Number(c.mem_usage_mb)) : 0,
        Number.isFinite(c.mem_limit_mb) ? Math.max(0, Number(c.mem_limit_mb)) : 0,
        JSON.stringify(ports),
        privileged,
        exposedAll,
        nowIso
      );

      if (status === "restarting" || status === "exited" || status === "dead") {
        hasDegradedSignal = true;
        insertSecurityEvent.run(
          nowIso,
          hostname,
          "",
          "Docker",
          "container_unhealthy",
          `Container ${name} is ${status} (${detailSafe})`,
          `Image ${imageSafe} on ${hostname} reported non-running state.`,
          status === "dead" ? "Critical" : "High",
          nowIso
        );
        securityEventsCreated++;
      }

      if (privileged) {
        insertSecurityEvent.run(
          nowIso,
          hostname,
          "",
          "Docker",
          "privileged_container",
          `Container ${name} running in privileged mode`,
          `Privileged container detected on ${hostname}. Ports: ${ports.join(", ") || "none"}.`,
          "High",
          nowIso
        );
        securityEventsCreated++;
      } else if (exposedAll && status === "running") {
        insertSecurityEvent.run(
          nowIso,
          hostname,
          "",
          "Docker",
          "exposed_all_interfaces",
          `Container ${name} bound to 0.0.0.0 (${ports.join(", ")})`,
          `Container port exposed on all network interfaces on ${hostname}.`,
          "Medium",
          nowIso
        );
        securityEventsCreated++;
      }
    }

    if (payload.full_snapshot && Array.isArray(payload.docker)) {
      if (seenContainerIds.length > 0) {
        const placeholders = seenContainerIds.map(() => "?").join(",");
        db.prepare(
          `DELETE FROM docker_containers WHERE hostname = ? AND container_id NOT IN (${placeholders})`
        ).run(hostname, ...seenContainerIds);
      } else {
        db.prepare(`DELETE FROM docker_containers WHERE hostname = ?`).run(hostname);
      }
    }

    // 5. Listening Ports ingestion & drift detection
    const seenPortKeys = new Set<string>();
    for (const p of portsBatch) {
      const protocol = String(p.protocol || "tcp").toLowerCase() === "udp" ? "udp" : "tcp";
      const bindAddress = sanitizeControlChars(String(p.bind_address || "0.0.0.0").trim(), 48);
      const port = Number(p.port);
      if (!Number.isInteger(port) || port <= 0 || port > 65535) continue;
      const processName = sanitizeControlChars(String(p.process_name || "unknown").trim(), 64) || "unknown";
      const pid = Number.isFinite(p.pid) ? Math.max(0, Math.round(Number(p.pid))) : 0;

      seenPortKeys.add(`${protocol}:${bindAddress}:${port}`);
      upsertPort.run(hostname, protocol, bindAddress, port, processName, pid, nowIso, nowIso);

      const baseline = findBaseline.get(hostname, port, protocol);
      if (!baseline) {
        hasDegradedSignal = true;
        const wildcard = isExposedAllInterfaces(bindAddress);
        insertSecurityEvent.run(
          nowIso,
          hostname,
          bindAddress,
          "Port Scan",
          "unexpected_port",
          `Unexpected open port ${port}/${protocol} (${processName}) on ${bindAddress}`,
          `Listening ${getServiceName(port)} socket (pid ${pid}) is not in the approved baseline for ${hostname}.`,
          wildcard ? "Critical" : "High",
          nowIso
        );
        securityEventsCreated++;
      }
    }

    if (payload.full_snapshot && Array.isArray(payload.ports)) {
      const existingRows = db
        .prepare(
          `SELECT id, protocol, bind_address, port FROM listening_ports WHERE hostname = ?`
        )
        .all(hostname) as Array<{
        id: number;
        protocol: string;
        bind_address: string;
        port: number;
      }>;
      const deletePort = db.prepare(`DELETE FROM listening_ports WHERE id = ?`);
      for (const row of existingRows) {
        if (!seenPortKeys.has(`${row.protocol}:${row.bind_address}:${row.port}`)) {
          deletePort.run(row.id);
        }
      }
    }

    // Update host health based on current container & port drift state
    const unhealthyCount = (
      db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM docker_containers
           WHERE hostname = ? AND status IN ('restarting', 'exited', 'dead')`
        )
        .get(hostname) as { cnt: number }
    ).cnt;

    const driftCount = (
      db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM listening_ports lp
           LEFT JOIN port_baselines pb
             ON pb.hostname = lp.hostname AND pb.port = lp.port AND LOWER(pb.protocol) = LOWER(lp.protocol)
           WHERE lp.hostname = ? AND pb.id IS NULL`
        )
        .get(hostname) as { cnt: number }
    ).cnt;

    const nextHostStatus =
      hasDegradedSignal || unhealthyCount > 0 || driftCount > 0 ? "degraded" : "online";
    db.prepare(`UPDATE hosts SET status = ? WHERE hostname = ?`).run(
      nextHostStatus,
      hostname
    );
  });

  tx();

  return {
    ok: true,
    hostname,
    ingested: {
      ssh: sshBatch.length,
      ufw: ufwBatch.length,
      docker: dockerBatch.length,
      ports: portsBatch.length,
      security_events: securityEventsCreated,
    },
  };
}
