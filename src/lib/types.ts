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
