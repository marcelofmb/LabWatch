import { getDb } from "./db";
import {
  assertWebhookTargetReachableSafe,
  parseSafeSecretHeader,
} from "./http-security";
import { sanitizeControlChars } from "./network";
import type {
  DetectionRuleRecord,
  RuleType,
  Severity,
  WebhookDeliveryRecord,
  WebhookProvider,
  WebhookPublicRecord,
  WebhookRecord,
} from "./types";

export interface AlertPayloadInput {
  ruleId: number | null;
  ruleName: string;
  hostname: string;
  summary: string;
  details: string;
  severity: Severity;
  timestamp?: string;
}

export interface EvaluatedRuleSummary {
  ruleId: number;
  ruleName: string;
  hostname: string;
  summary: string;
  severity: Severity;
}

const SEVERITY_DISCORD_COLOR: Record<Severity, number> = {
  Critical: 0xef4444,
  High: 0xf97316,
  Medium: 0xf59e0b,
  Low: 0x3b82f6,
  Healthy: 0x10b981,
};

function mapRuleRow(row: {
  id: number;
  name: string;
  description: string;
  rule_type: string;
  enabled: number;
  threshold: number;
  window_minutes: number;
  severity: string;
  webhook_id: number | null;
  cooldown_minutes: number;
  last_triggered_at: string | null;
  trigger_count: number;
  created_at: string;
}): DetectionRuleRecord {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    rule_type: row.rule_type as RuleType,
    enabled: Boolean(row.enabled),
    threshold: row.threshold,
    window_minutes: row.window_minutes,
    severity: row.severity as Severity,
    webhook_id: row.webhook_id,
    cooldown_minutes: row.cooldown_minutes,
    last_triggered_at: row.last_triggered_at,
    trigger_count: row.trigger_count,
    created_at: row.created_at,
  };
}

export function mapWebhookRow(row: {
  id: number;
  name: string;
  provider: string;
  url: string;
  enabled: number;
  secret_header: string;
  created_at: string;
}): WebhookRecord {
  return {
    id: row.id,
    name: row.name,
    provider: row.provider as WebhookProvider,
    url: row.url,
    enabled: Boolean(row.enabled),
    secret_header: row.secret_header,
    created_at: row.created_at,
  };
}

export function maskWebhookUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    const segments = u.pathname.split("/").filter(Boolean);
    if (segments.length === 0) return u.origin;
    const prefix = segments.slice(0, Math.min(2, segments.length)).join("/");
    return `${u.origin}/${prefix}/***`;
  } catch {
    return "https://***";
  }
}

export function toPublicWebhook(wh: WebhookRecord): WebhookPublicRecord {
  return {
    id: wh.id,
    name: wh.name,
    provider: wh.provider,
    url_masked: maskWebhookUrl(wh.url),
    enabled: wh.enabled,
    has_secret_header: wh.secret_header.trim().length > 0,
    created_at: wh.created_at,
  };
}

export function mapDeliveryRow(row: {
  id: number;
  webhook_id: number | null;
  webhook_name: string;
  provider: string;
  rule_id: number | null;
  rule_name: string;
  event_summary: string;
  severity: string;
  status: string;
  http_status: number | null;
  response_body: string;
  payload_json: string;
  is_test: number;
  created_at: string;
}): WebhookDeliveryRecord {
  return {
    id: row.id,
    webhook_id: row.webhook_id,
    webhook_name: row.webhook_name,
    provider: row.provider as WebhookProvider,
    rule_id: row.rule_id,
    rule_name: row.rule_name,
    event_summary: row.event_summary,
    severity: row.severity as Severity,
    status: row.status as WebhookDeliveryRecord["status"],
    http_status: row.http_status,
    response_body: row.response_body,
    payload_json: row.payload_json,
    is_test: Boolean(row.is_test),
    created_at: row.created_at,
  };
}

export function formatWebhookPayload(
  provider: WebhookProvider,
  alert: AlertPayloadInput
): Record<string, unknown> {
  const ts = alert.timestamp || new Date().toISOString();

  if (provider === "discord") {
    return {
      username: "LabWatch",
      embeds: [
        {
          title: `[${alert.severity}] ${alert.ruleName}`,
          description: alert.summary,
          color: SEVERITY_DISCORD_COLOR[alert.severity] ?? 0xf59e0b,
          fields: [
            { name: "Host", value: alert.hostname, inline: true },
            { name: "Severity", value: alert.severity, inline: true },
            { name: "Details", value: alert.details || "—", inline: false },
          ],
          timestamp: ts,
        },
      ],
    };
  }

  if (provider === "slack") {
    return {
      text: `[${alert.severity}] ${alert.ruleName} on ${alert.hostname}: ${alert.summary}`,
      blocks: [
        {
          type: "header",
          text: {
            type: "plain_text",
            text: `LabWatch · ${alert.severity}: ${alert.ruleName}`,
          },
        },
        {
          type: "section",
          fields: [
            { type: "mrkdwn", text: `*Host:*\n\`${alert.hostname}\`` },
            { type: "mrkdwn", text: `*Severity:*\n${alert.severity}` },
          ],
        },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: `*Summary:* ${alert.summary}\n${alert.details}`,
          },
        },
      ],
    };
  }

  return {
    source: "labwatch",
    rule_id: alert.ruleId,
    rule_name: alert.ruleName,
    hostname: alert.hostname,
    severity: alert.severity,
    summary: alert.summary,
    details: alert.details,
    timestamp: ts,
  };
}

function isPlaceholderUrl(url: string): boolean {
  return (
    url.includes(".example.invalid") ||
    url.includes("sample-labwatch-token") ||
    url.includes("sample-token")
  );
}

export async function dispatchWebhook(
  webhook: Pick<WebhookRecord, "id" | "name" | "provider" | "url" | "secret_header">,
  alert: AlertPayloadInput,
  isTest = false
): Promise<WebhookDeliveryRecord> {
  const db = getDb();
  const payload = formatWebhookPayload(webhook.provider, alert);
  const payloadJson = JSON.stringify(payload, null, 2);
  const nowIso = new Date().toISOString();

  let status: WebhookDeliveryRecord["status"] = "failed";
  let httpStatus: number | null = null;
  let responseBody = "";

  if (isPlaceholderUrl(webhook.url)) {
    status = "simulated";
    httpStatus = 200;
    responseBody =
      "Simulated delivery (sample placeholder URL). Replace with a real webhook URL for live HTTP delivery.";
  } else {
    try {
      const safeTarget = await assertWebhookTargetReachableSafe(webhook.url);
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        "User-Agent": "LabWatch-Alerting/1.0",
      };

      const parsedSecret = parseSafeSecretHeader(webhook.secret_header);
      if (!parsedSecret.ok) {
        throw new Error(parsedSecret.error);
      }
      if (parsedSecret.header) {
        headers[parsedSecret.header[0]] = parsedSecret.header[1];
      }

      const res = await fetch(safeTarget.toString(), {
        method: "POST",
        headers,
        body: payloadJson,
        redirect: "error",
        signal: AbortSignal.timeout(5000),
      });
      httpStatus = res.status;
      responseBody = sanitizeControlChars(await res.text(), 1000) || res.statusText;
      status = res.ok ? "delivered" : "failed";
    } catch (err) {
      status = "failed";
      httpStatus = null;
      const msg = err instanceof Error ? err.message : "Delivery failed";
      responseBody = msg.includes("Blocked") || msg.includes("DNS") || msg.includes("Invalid")
        ? sanitizeControlChars(msg, 300)
        : "Outbound webhook request failed";
    }
  }

  const info = db
    .prepare(`
      INSERT INTO webhook_deliveries
        (webhook_id, webhook_name, provider, rule_id, rule_name, event_summary, severity, status, http_status, response_body, payload_json, is_test, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `)
    .run(
      webhook.id ?? null,
      webhook.name,
      webhook.provider,
      alert.ruleId,
      alert.ruleName,
      alert.summary,
      alert.severity,
      status,
      httpStatus,
      responseBody,
      payloadJson,
      isTest ? 1 : 0,
      nowIso
    );

  const inserted = db
    .prepare(`SELECT * FROM webhook_deliveries WHERE id = ?`)
    .get(Number(info.lastInsertRowid)) as Parameters<typeof mapDeliveryRow>[0];

  return mapDeliveryRow(inserted);
}

export function listDetectionRules(): DetectionRuleRecord[] {
  const db = getDb();
  const rows = db
    .prepare(`SELECT * FROM detection_rules ORDER BY enabled DESC, id ASC`)
    .all() as Array<Parameters<typeof mapRuleRow>[0]>;
  return rows.map(mapRuleRow);
}

export function listWebhooks(): WebhookRecord[] {
  const db = getDb();
  const rows = db
    .prepare(`SELECT * FROM webhooks ORDER BY enabled DESC, id ASC`)
    .all() as Array<Parameters<typeof mapWebhookRow>[0]>;
  return rows.map(mapWebhookRow);
}

export function listPublicWebhooks(): WebhookPublicRecord[] {
  return listWebhooks().map(toPublicWebhook);
}

export async function evaluateRules(
  targetHostname?: string
): Promise<{ evaluated: number; triggered: EvaluatedRuleSummary[] }> {
  const db = getDb();
  const enabledRules = listDetectionRules().filter((r) => r.enabled);
  const hosts: string[] = targetHostname
    ? [targetHostname]
    : (
        db.prepare(`SELECT hostname FROM hosts ORDER BY hostname ASC`).all() as Array<{
          hostname: string;
        }>
      ).map((h) => h.hostname);

  const enabledWebhooks = listWebhooks().filter((w) => w.enabled);
  const triggered: EvaluatedRuleSummary[] = [];
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();

  for (const rule of enabledRules) {
    if (rule.last_triggered_at) {
      const lastMs = new Date(rule.last_triggered_at).getTime();
      const cooldownMs = Math.max(1, rule.cooldown_minutes) * 60_000;
      if (!Number.isNaN(lastMs) && nowMs - lastMs < cooldownMs) {
        continue;
      }
    }

    const windowIso = new Date(
      nowMs - Math.max(1, rule.window_minutes) * 60_000
    ).toISOString();

    let match: {
      hostname: string;
      sourceIp: string;
      category: "SSH" | "UFW" | "Docker" | "Port Scan";
      summary: string;
      details: string;
    } | null = null;

    for (const host of hosts) {
      if (rule.rule_type === "ssh_threshold") {
        const row = db
          .prepare(`
            SELECT source_ip, COUNT(*) AS cnt
            FROM ssh_events
            WHERE hostname = ?
              AND timestamp >= ?
              AND event_type IN ('failed_password', 'invalid_user')
              AND source_ip != '' AND source_ip != 'local'
            GROUP BY source_ip
            HAVING cnt >= ?
            ORDER BY cnt DESC
            LIMIT 1
          `)
          .get(host, windowIso, rule.threshold) as
          | { source_ip: string; cnt: number }
          | undefined;
        if (row) {
          match = {
            hostname: host,
            sourceIp: row.source_ip,
            category: "SSH",
            summary: `[Rule: ${rule.name}] ${row.cnt} failed SSH logins from ${row.source_ip} in ${rule.window_minutes}m`,
            details: `Threshold >= ${rule.threshold} failures within ${rule.window_minutes} minutes exceeded on ${host}.`,
          };
          break;
        }
      } else if (rule.rule_type === "ufw_threshold") {
        const row = db
          .prepare(`
            SELECT source_ip, COUNT(*) AS cnt
            FROM ufw_events
            WHERE hostname = ?
              AND timestamp >= ?
              AND action = 'BLOCK'
            GROUP BY source_ip
            HAVING cnt >= ?
            ORDER BY cnt DESC
            LIMIT 1
          `)
          .get(host, windowIso, rule.threshold) as
          | { source_ip: string; cnt: number }
          | undefined;
        if (row) {
          match = {
            hostname: host,
            sourceIp: row.source_ip,
            category: "UFW",
            summary: `[Rule: ${rule.name}] ${row.cnt} UFW BLOCK drops from ${row.source_ip} in ${rule.window_minutes}m`,
            details: `Threshold >= ${rule.threshold} firewall drops within ${rule.window_minutes} minutes exceeded on ${host}.`,
          };
          break;
        }
      } else if (rule.rule_type === "unexpected_port") {
        const rows = db
          .prepare(`
            SELECT lp.port, lp.protocol, lp.process_name, lp.bind_address
            FROM listening_ports lp
            LEFT JOIN port_baselines pb
              ON pb.hostname = lp.hostname
             AND pb.port = lp.port
             AND LOWER(pb.protocol) = LOWER(lp.protocol)
            WHERE lp.hostname = ? AND pb.id IS NULL
          `)
          .all(host) as Array<{
          port: number;
          protocol: string;
          process_name: string;
          bind_address: string;
        }>;
        if (rows.length >= rule.threshold) {
          const list = rows
            .slice(0, 4)
            .map((p) => `${p.port}/${p.protocol} (${p.process_name})`)
            .join(", ");
          match = {
            hostname: host,
            sourceIp: rows[0].bind_address,
            category: "Port Scan",
            summary: `[Rule: ${rule.name}] ${rows.length} unexpected open port${rows.length > 1 ? "s" : ""} on ${host}`,
            details: `Unbaselined sockets detected: ${list}.`,
          };
          break;
        }
      } else if (rule.rule_type === "container_restart_loop") {
        const unhealthyContainers = db
          .prepare(`
            SELECT name, status
            FROM docker_containers
            WHERE hostname = ? AND status IN ('restarting', 'exited', 'dead')
          `)
          .all(host) as Array<{ name: string; status: string }>;

        const recentEvents = (
          db
            .prepare(`
              SELECT COUNT(*) AS cnt FROM security_events
              WHERE hostname = ?
                AND event_type = 'container_unhealthy'
                AND timestamp >= ?
            `)
            .get(host, windowIso) as { cnt: number }
        ).cnt;

        if (unhealthyContainers.length >= rule.threshold || recentEvents >= rule.threshold) {
          const names = unhealthyContainers.map((c) => `${c.name} (${c.status})`).join(", ");
          match = {
            hostname: host,
            sourceIp: "",
            category: "Docker",
            summary: `[Rule: ${rule.name}] Container instability detected on ${host}`,
            details: names
              ? `Unhealthy containers: ${names}.`
              : `${recentEvents} container unhealthy events within ${rule.window_minutes}m.`,
          };
          break;
        }
      }
    }

    if (!match) continue;

    db.prepare(`
      INSERT INTO security_events
        (timestamp, hostname, source_ip, category, event_type, summary, details, severity, status, created_at)
      VALUES (?, ?, ?, ?, 'rule_triggered', ?, ?, ?, 'Open', ?)
    `).run(
      nowIso,
      match.hostname,
      match.sourceIp,
      match.category,
      match.summary,
      match.details,
      rule.severity,
      nowIso
    );

    db.prepare(`
      UPDATE detection_rules
      SET last_triggered_at = ?, trigger_count = trigger_count + 1
      WHERE id = ?
    `).run(nowIso, rule.id);

    triggered.push({
      ruleId: rule.id,
      ruleName: rule.name,
      hostname: match.hostname,
      summary: match.summary,
      severity: rule.severity,
    });

    const targetWebhooks =
      rule.webhook_id !== null
        ? enabledWebhooks.filter((w) => w.id === rule.webhook_id)
        : enabledWebhooks;

    for (const wh of targetWebhooks) {
      await dispatchWebhook(wh, {
        ruleId: rule.id,
        ruleName: rule.name,
        hostname: match.hostname,
        summary: match.summary,
        details: match.details,
        severity: rule.severity,
        timestamp: nowIso,
      });
    }
  }

  return {
    evaluated: enabledRules.length,
    triggered,
  };
}
