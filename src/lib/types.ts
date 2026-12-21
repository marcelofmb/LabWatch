export type Severity = "Critical" | "High" | "Medium" | "Low" | "Healthy";
export type EventCategory = "SSH" | "UFW" | "Docker" | "Port Scan";
export type EventStatus = "Open" | "Acknowledged" | "Resolved";
export type HostStatus = "online" | "degraded" | "offline";

export interface HostRecord {
  id: number;
  hostname: string;
  ip_address: string;
  os_info: string;
  status: HostStatus;
  last_seen: string;
}

export interface SecurityEventRecord {
  id: number;
  timestamp: string;
  hostname: string;
  source_ip: string;
  category: EventCategory;
  event_type: string;
  summary: string;
  details: string;
  severity: Severity;
  status: EventStatus;
  created_at: string;
}

export interface SshEventRecord {
  id: number;
  timestamp: string;
  hostname: string;
  event_type:
    | "failed_password"
    | "invalid_user"
    | "accepted_publickey"
    | "accepted_password"
    | "sudo_escalation";
  username: string;
  source_ip: string;
  port: number;
  auth_method: string;
  command: string;
  raw_log: string;
  severity: Severity;
}

export interface UfwEventRecord {
  id: number;
  timestamp: string;
  hostname: string;
  action: "BLOCK" | "ALLOW";
  interface_in: string;
  interface_out: string;
  source_ip: string;
  dest_ip: string;
  source_port: number;
  dest_port: number;
  protocol: string;
  raw_log: string;
}

export interface DockerContainerRecord {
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
  ports: string[];
  privileged: boolean;
  exposed_all_interfaces: boolean;
  updated_at: string;
}

export interface PortBaselineRecord {
  id: number;
  hostname: string;
  port: number;
  protocol: string;
  process_name: string;
  notes: string;
  approved_at: string;
}

export interface ListeningPortRecord {
  id: number;
  hostname: string;
  protocol: string;
  bind_address: string;
  port: number;
  process_name: string;
  pid: number;
  first_seen: string;
  last_seen: string;
  expected: boolean;
  baseline_id: number | null;
  baseline_notes: string;
  service_name: string;
}

export interface HourlyTrafficPoint {
  hour: string;
  label: string;
  sshFailed: number;
  ufwBlocked: number;
}

export interface IngestSshInput {
  timestamp?: string;
  event_type:
    | "failed_password"
    | "invalid_user"
    | "accepted_publickey"
    | "accepted_password"
    | "sudo_escalation";
  username: string;
  source_ip?: string;
  port?: number;
  auth_method?: string;
  command?: string;
  raw_log?: string;
  severity?: Severity;
}

export interface IngestUfwInput {
  timestamp?: string;
  action: "BLOCK" | "ALLOW" | string;
  interface_in?: string;
  interface_out?: string;
  source_ip: string;
  dest_ip?: string;
  source_port?: number;
  dest_port: number;
  protocol?: string;
  raw_log?: string;
}

export interface IngestDockerInput {
  container_id: string;
  name: string;
  image?: string;
  status: string;
  state_detail?: string;
  uptime_seconds?: number;
  cpu_percent?: number;
  mem_usage_mb?: number;
  mem_limit_mb?: number;
  ports?: string[];
  privileged?: boolean;
}

export interface IngestPortInput {
  protocol: string;
  bind_address?: string;
  port: number;
  process_name?: string;
  pid?: number;
}

export interface IngestPayload {
  hostname: string;
  ip_address?: string;
  os_info?: string;
  full_snapshot?: boolean;
  type?: "ssh" | "ufw" | "docker" | "ports";
  events?: Array<IngestSshInput | IngestUfwInput | IngestDockerInput | IngestPortInput>;
  ssh?: IngestSshInput[];
  ufw?: IngestUfwInput[];
  docker?: IngestDockerInput[];
  ports?: IngestPortInput[];
}

export interface IngestResult {
  ok: true;
  hostname: string;
  ingested: {
    ssh: number;
    ufw: number;
    docker: number;
    ports: number;
    security_events: number;
  };
}

export type RuleType =
  | "ssh_threshold"
  | "ufw_threshold"
  | "unexpected_port"
  | "container_restart_loop";

export type WebhookProvider = "discord" | "slack" | "generic";

export type DeliveryStatus = "delivered" | "failed" | "simulated";

export interface DetectionRuleRecord {
  id: number;
  name: string;
  description: string;
  rule_type: RuleType;
  enabled: boolean;
  threshold: number;
  window_minutes: number;
  severity: Severity;
  webhook_id: number | null;
  cooldown_minutes: number;
  last_triggered_at: string | null;
  trigger_count: number;
  created_at: string;
}

export interface WebhookRecord {
  id: number;
  name: string;
  provider: WebhookProvider;
  url: string;
  enabled: boolean;
  secret_header: string;
  created_at: string;
}

export interface WebhookPublicRecord {
  id: number;
  name: string;
  provider: WebhookProvider;
  url_masked: string;
  enabled: boolean;
  has_secret_header: boolean;
  created_at: string;
}

export interface WebhookDeliveryRecord {
  id: number;
  webhook_id: number | null;
  webhook_name: string;
  provider: WebhookProvider;
  rule_id: number | null;
  rule_name: string;
  event_summary: string;
  severity: Severity;
  status: DeliveryStatus;
  http_status: number | null;
  response_body: string;
  payload_json: string;
  is_test: boolean;
  created_at: string;
}

export interface ApiKeyRecord {
  id: number;
  name: string;
  key_prefix: string;
  last_used_at: string | null;
  created_at: string;
  revoked: boolean;
}

export interface RetentionRunRecord {
  id: number;
  ran_at: string;
  retention_days: number;
  deleted_security_events: number;
  deleted_ssh_events: number;
  deleted_ufw_events: number;
  deleted_webhook_deliveries: number;
  trigger_source: "manual" | "scheduled";
}

export interface TopologyHostNode extends HostRecord {
  containers: DockerContainerRecord[];
  ports: ListeningPortRecord[];
  recentAlerts: SecurityEventRecord[];
  openAlertsCount: number;
  unexpectedPortsCount: number;
  unhealthyContainersCount: number;
  attackHits24h: number;
  severity: Severity;
}

export interface TopologyAttackerNode {
  ip: string;
  sshAttempts: number;
  ufwBlocks: number;
  totalHits: number;
  severity: Severity;
  targetedUsers: string[];
  targetedPorts: number[];
  targetedHosts: Array<{
    hostname: string;
    hits: number;
    categories: string[];
    severity: Severity;
    lastSeen: string;
  }>;
  recentAlerts: SecurityEventRecord[];
  lastSeen: string;
}

export interface TopologyEdge {
  id: string;
  from: string;
  to: string;
  kind: "attack" | "container";
  severity: Severity;
  label: string;
  weight: number;
}

export interface TopologyResponse {
  hosts: TopologyHostNode[];
  attackers: TopologyAttackerNode[];
  edges: TopologyEdge[];
  summary: {
    totalHosts: number;
    degradedHosts: number;
    activeAttackers: number;
    exposedContainers: number;
    totalAttackEdges: number;
  };
}

export interface CommandSearchResponse {
  hosts: Array<{
    hostname: string;
    ip_address: string;
    status: HostStatus;
    os_info: string;
  }>;
  ips: Array<{
    ip: string;
    sshAttempts: number;
    ufwBlocks: number;
    totalHits: number;
    primaryTarget: "ssh" | "firewall";
  }>;
  containers: Array<{
    container_id: string;
    name: string;
    hostname: string;
    status: string;
    privileged: boolean;
  }>;
  rules: Array<{
    id: number;
    name: string;
    rule_type: RuleType;
    severity: Severity;
    enabled: boolean;
  }>;
}

