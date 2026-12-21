import { z } from "zod";
import { isValidIpLiteral, sanitizeControlChars } from "./network";

const HOSTNAME_RE = /^[a-zA-Z0-9._-]{1,128}$/;
const NO_NUL_RE = /^[^\x00]*$/;

function safeString(maxLen: number, minLen = 0) {
  return z
    .string()
    .min(minLen)
    .max(maxLen)
    .regex(NO_NUL_RE, "Null bytes are not allowed")
    .transform((s) => sanitizeControlChars(s.trim(), maxLen));
}

export const HostnameSchema = z
  .string()
  .trim()
  .min(1, "hostname is required")
  .max(128)
  .regex(HOSTNAME_RE, "Invalid hostname format");

export const StrictIpSchema = z
  .string()
  .trim()
  .min(2)
  .max(45)
  .refine(isValidIpLiteral, "Invalid IPv4/IPv6 address");

export const SshSourceIpSchema = z
  .string()
  .trim()
  .max(45)
  .refine(
    (v) => v === "" || v === "local" || isValidIpLiteral(v),
    "Invalid source_ip"
  );

export const BindAddressSchema = z
  .string()
  .trim()
  .min(1)
  .max(48)
  .refine((v) => {
    if (v === "*" || v === "::" || v === "[::]") return true;
    const stripped = v.startsWith("[") && v.endsWith("]") ? v.slice(1, -1) : v;
    return isValidIpLiteral(stripped);
  }, "Invalid bind_address");

export const SeveritySchema = z.enum(["Critical", "High", "Medium", "Low", "Healthy"]);
export const EventStatusSchema = z.enum(["Open", "Acknowledged", "Resolved"]);
export const RuleTypeSchema = z.enum([
  "ssh_threshold",
  "ufw_threshold",
  "unexpected_port",
  "container_restart_loop",
]);
export const WebhookProviderSchema = z.enum(["discord", "slack", "generic"]);

export const IngestSshEventSchema = z
  .object({
    timestamp: safeString(64).optional(),
    event_type: z.enum([
      "failed_password",
      "invalid_user",
      "accepted_publickey",
      "accepted_password",
      "sudo_escalation",
    ]),
    username: safeString(64, 1),
    source_ip: SshSourceIpSchema.optional().default("local"),
    port: z.number().int().min(0).max(65535).optional().default(22),
    auth_method: safeString(64).optional().default(""),
    command: safeString(512).optional().default(""),
    raw_log: safeString(4096).optional().default(""),
    severity: SeveritySchema.optional(),
  })
  .strict();

export const IngestUfwEventSchema = z
  .object({
    timestamp: safeString(64).optional(),
    action: z.enum(["BLOCK", "ALLOW", "block", "allow"]),
    interface_in: safeString(32).optional().default("eth0"),
    interface_out: safeString(32).optional().default(""),
    source_ip: StrictIpSchema,
    dest_ip: z
      .string()
      .trim()
      .max(45)
      .refine((v) => v === "" || isValidIpLiteral(v), "Invalid dest_ip")
      .optional()
      .default(""),
    source_port: z.number().int().min(0).max(65535).optional().default(0),
    dest_port: z.number().int().min(0).max(65535),
    protocol: z.enum(["TCP", "UDP", "tcp", "udp"]).optional().default("TCP"),
    raw_log: safeString(4096).optional().default(""),
  })
  .strict();

export const IngestDockerEventSchema = z
  .object({
    container_id: z
      .string()
      .trim()
      .min(1)
      .max(64)
      .regex(/^[a-zA-Z0-9._-]+$/, "Invalid container_id"),
    name: safeString(128, 1),
    image: safeString(256).optional().default("unknown"),
    status: z.enum(["running", "restarting", "exited", "dead", "paused", "created", "unknown"]),
    state_detail: safeString(128).optional().default(""),
    uptime_seconds: z.number().min(0).max(315_360_000).optional().default(0),
    cpu_percent: z.number().min(0).max(6400).optional().default(0),
    mem_usage_mb: z.number().min(0).max(1_048_576).optional().default(0),
    mem_limit_mb: z.number().min(0).max(1_048_576).optional().default(0),
    ports: z.array(safeString(128, 1)).max(64).optional().default([]),
    privileged: z.boolean().optional().default(false),
  })
  .strict();

export const IngestPortEventSchema = z
  .object({
    protocol: z.enum(["tcp", "udp", "TCP", "UDP"]),
    bind_address: BindAddressSchema.optional().default("0.0.0.0"),
    port: z.number().int().min(1).max(65535),
    process_name: safeString(64).optional().default("unknown"),
    pid: z.number().int().min(0).max(4_194_304).optional().default(0),
  })
  .strict();

const BaseIngestFields = {
  hostname: HostnameSchema,
  ip_address: z
    .string()
    .trim()
    .max(45)
    .refine((v) => v === "" || v === "unknown" || isValidIpLiteral(v), "Invalid ip_address")
    .optional(),
  os_info: safeString(128).optional(),
  full_snapshot: z.boolean().optional(),
};

const MultiBatchIngestSchema = z
  .object({
    ...BaseIngestFields,
    ssh: z.array(IngestSshEventSchema).max(500).optional(),
    ufw: z.array(IngestUfwEventSchema).max(500).optional(),
    docker: z.array(IngestDockerEventSchema).max(200).optional(),
    ports: z.array(IngestPortEventSchema).max(500).optional(),
  })
  .strict()
  .refine(
    (d) =>
      d.ssh !== undefined ||
      d.ufw !== undefined ||
      d.docker !== undefined ||
      d.ports !== undefined,
    "Payload must include at least one of: ssh, ufw, docker, ports"
  );

const SingleTypedIngestSchema = z.discriminatedUnion("type", [
  z
    .object({
      ...BaseIngestFields,
      type: z.literal("ssh"),
      events: z.array(IngestSshEventSchema).max(500),
    })
    .strict(),
  z
    .object({
      ...BaseIngestFields,
      type: z.literal("ufw"),
      events: z.array(IngestUfwEventSchema).max(500),
    })
    .strict(),
  z
    .object({
      ...BaseIngestFields,
      type: z.literal("docker"),
      events: z.array(IngestDockerEventSchema).max(200),
    })
    .strict(),
  z
    .object({
      ...BaseIngestFields,
      type: z.literal("ports"),
      events: z.array(IngestPortEventSchema).max(500),
    })
    .strict(),
]);

export const IngestPayloadSchema = z.union([
  SingleTypedIngestSchema,
  MultiBatchIngestSchema,
]);

export const EventStatusPatchSchema = z
  .object({
    status: EventStatusSchema,
  })
  .strict();

export const PortBaselineCreateSchema = z
  .object({
    hostname: HostnameSchema,
    port: z.number().int().min(1).max(65535),
    protocol: z.enum(["tcp", "udp", "TCP", "UDP"]).default("tcp"),
    process_name: safeString(64).optional().default(""),
    notes: safeString(256).optional().default("Approved via LabWatch UI"),
  })
  .strict();

export const PortBaselineDeleteSchema = z.union([
  z.object({ id: z.number().int().positive() }).strict(),
  z
    .object({
      hostname: HostnameSchema,
      port: z.number().int().min(1).max(65535),
      protocol: z.enum(["tcp", "udp", "TCP", "UDP"]),
    })
    .strict(),
]);

export const RuleCreateSchema = z
  .object({
    name: safeString(120, 1),
    description: safeString(500).optional().default(""),
    rule_type: RuleTypeSchema,
    enabled: z.boolean().optional().default(true),
    threshold: z.number().int().min(1).max(100_000).default(5),
    window_minutes: z.number().int().min(1).max(1440).default(5),
    severity: SeveritySchema.default("High"),
    webhook_id: z.number().int().positive().nullable().optional().default(null),
    cooldown_minutes: z.number().int().min(1).max(10_080).optional().default(10),
  })
  .strict();

export const RulePatchSchema = z
  .object({
    name: safeString(120, 1).optional(),
    description: safeString(500).optional(),
    rule_type: RuleTypeSchema.optional(),
    enabled: z.boolean().optional(),
    threshold: z.number().int().min(1).max(100_000).optional(),
    window_minutes: z.number().int().min(1).max(1440).optional(),
    severity: SeveritySchema.optional(),
    webhook_id: z.number().int().positive().nullable().optional(),
    cooldown_minutes: z.number().int().min(1).max(10_080).optional(),
  })
  .strict();

export const WebhookCreateSchema = z
  .object({
    name: safeString(120, 1),
    provider: WebhookProviderSchema.default("generic"),
    url: z.string().trim().min(10).max(1024),
    enabled: z.boolean().optional().default(true),
    secret_header: safeString(512).optional().default(""),
  })
  .strict();

export const WebhookPatchSchema = z
  .object({
    name: safeString(120, 1).optional(),
    provider: WebhookProviderSchema.optional(),
    url: z.string().trim().min(10).max(1024).optional(),
    enabled: z.boolean().optional(),
    secret_header: safeString(512).optional(),
  })
  .strict();

export const WebhookTestSchema = z
  .object({
    webhookId: z.number().int().positive(),
  })
  .strict();

export const SettingsPatchSchema = z
  .object({
    retentionDays: z.number().int().min(1).max(3650).optional(),
    autoEnabled: z.boolean().optional(),
    requireApiKey: z.boolean().optional(),
  })
  .strict();

export const RetentionRunSchema = z
  .object({
    retentionDays: z.number().int().min(1).max(3650).optional(),
  })
  .strict();

export const ApiKeyCreateSchema = z
  .object({
    name: safeString(120, 1),
  })
  .strict();

export const ApiKeyDeleteSchema = z
  .object({
    id: z.number().int().positive(),
  })
  .strict();

export const SimulatorPostSchema = z
  .object({
    enabled: z.boolean().optional(),
    tick: z.boolean().optional(),
  })
  .strict();

export const AuthSessionPostSchema = z
  .object({
    apiKey: z.string().trim().min(1).max(256),
  })
  .strict();
