import Database from "better-sqlite3";
import fs from "node:fs";
import path from "node:path";
import { seedDatabase, seedV2Defaults } from "./seed";

declare global {
  var __labwatchDb: Database.Database | undefined;
}

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS hosts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  hostname TEXT NOT NULL UNIQUE,
  ip_address TEXT NOT NULL DEFAULT 'unknown',
  os_info TEXT NOT NULL DEFAULT 'Linux',
  status TEXT NOT NULL DEFAULT 'online',
  last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp TEXT NOT NULL,
  hostname TEXT NOT NULL,
  source_ip TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL,
  event_type TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'Open',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ssh_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp TEXT NOT NULL,
  hostname TEXT NOT NULL,
  event_type TEXT NOT NULL,
  username TEXT NOT NULL,
  source_ip TEXT NOT NULL DEFAULT '',
  port INTEGER NOT NULL DEFAULT 22,
  auth_method TEXT NOT NULL DEFAULT '',
  command TEXT NOT NULL DEFAULT '',
  raw_log TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'Medium'
);

CREATE TABLE IF NOT EXISTS ufw_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp TEXT NOT NULL,
  hostname TEXT NOT NULL,
  action TEXT NOT NULL,
  interface_in TEXT NOT NULL DEFAULT '',
  interface_out TEXT NOT NULL DEFAULT '',
  source_ip TEXT NOT NULL,
  dest_ip TEXT NOT NULL DEFAULT '',
  source_port INTEGER NOT NULL DEFAULT 0,
  dest_port INTEGER NOT NULL DEFAULT 0,
  protocol TEXT NOT NULL DEFAULT 'TCP',
  raw_log TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS docker_containers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  hostname TEXT NOT NULL,
  container_id TEXT NOT NULL,
  name TEXT NOT NULL,
  image TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  state_detail TEXT NOT NULL DEFAULT '',
  uptime_seconds INTEGER NOT NULL DEFAULT 0,
  cpu_percent REAL NOT NULL DEFAULT 0,
  mem_usage_mb REAL NOT NULL DEFAULT 0,
  mem_limit_mb REAL NOT NULL DEFAULT 0,
  ports_json TEXT NOT NULL DEFAULT '[]',
  privileged INTEGER NOT NULL DEFAULT 0,
  exposed_all_interfaces INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  UNIQUE(hostname, container_id)
);

CREATE TABLE IF NOT EXISTS port_baselines (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  hostname TEXT NOT NULL,
  port INTEGER NOT NULL,
  protocol TEXT NOT NULL,
  process_name TEXT NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '',
  approved_at TEXT NOT NULL,
  UNIQUE(hostname, port, protocol)
);

CREATE TABLE IF NOT EXISTS listening_ports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  hostname TEXT NOT NULL,
  protocol TEXT NOT NULL,
  bind_address TEXT NOT NULL,
  port INTEGER NOT NULL,
  process_name TEXT NOT NULL DEFAULT 'unknown',
  pid INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  UNIQUE(hostname, protocol, bind_address, port)
);

CREATE TABLE IF NOT EXISTS app_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhooks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  provider TEXT NOT NULL,
  url TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  secret_header TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS detection_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  rule_type TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  threshold INTEGER NOT NULL DEFAULT 5,
  window_minutes INTEGER NOT NULL DEFAULT 5,
  severity TEXT NOT NULL DEFAULT 'High',
  webhook_id INTEGER,
  cooldown_minutes INTEGER NOT NULL DEFAULT 10,
  last_triggered_at TEXT,
  trigger_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY (webhook_id) REFERENCES webhooks(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  webhook_id INTEGER,
  webhook_name TEXT NOT NULL,
  provider TEXT NOT NULL,
  rule_id INTEGER,
  rule_name TEXT NOT NULL DEFAULT '',
  event_summary TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'Medium',
  status TEXT NOT NULL,
  http_status INTEGER,
  response_body TEXT NOT NULL DEFAULT '',
  payload_json TEXT NOT NULL DEFAULT '{}',
  is_test INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL,
  last_used_at TEXT,
  created_at TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS retention_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ran_at TEXT NOT NULL,
  retention_days INTEGER NOT NULL,
  deleted_security_events INTEGER NOT NULL DEFAULT 0,
  deleted_ssh_events INTEGER NOT NULL DEFAULT 0,
  deleted_ufw_events INTEGER NOT NULL DEFAULT 0,
  deleted_webhook_deliveries INTEGER NOT NULL DEFAULT 0,
  trigger_source TEXT NOT NULL DEFAULT 'manual'
);

CREATE INDEX IF NOT EXISTS idx_security_events_ts ON security_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_cat_status ON security_events(category, status);
CREATE INDEX IF NOT EXISTS idx_ssh_events_ts ON ssh_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_ssh_events_ip ON ssh_events(source_ip);
CREATE INDEX IF NOT EXISTS idx_ufw_events_ts ON ufw_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_ufw_events_port ON ufw_events(dest_port);
CREATE INDEX IF NOT EXISTS idx_ufw_events_ip ON ufw_events(source_ip);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_ts ON webhook_deliveries(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash);
`;

function restrictSqlitePermissions(dbPath: string): void {
  for (const suffix of ["", "-wal", "-shm"]) {
    const filePath = dbPath + suffix;
    try {
      if (fs.existsSync(filePath)) {
        fs.chmodSync(filePath, 0o600);
      }
    } catch {
      // Ignore chmod failures on filesystems that don't support POSIX modes
    }
  }
}

function initDatabase(): Database.Database {
  const dbPath =
    process.env.LABWATCH_DB_PATH ||
    path.join(process.cwd(), "data", "labwatch.db");
  const dbDir = path.dirname(dbPath);
  fs.mkdirSync(dbDir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dbDir, 0o700);
  } catch {
    // Ignore on filesystems without POSIX chmod support
  }

  const db = new Database(dbPath);
  db.pragma("journal_mode = WAL");
  db.pragma("foreign_keys = ON");
  db.pragma("busy_timeout = 5000");

  db.exec(SCHEMA_SQL);

  const seedDemoEnabled = process.env.LABWATCH_SEED_DEMO !== "false";

  const seededRow = db
    .prepare("SELECT value FROM app_settings WHERE key = 'seeded'")
    .get() as { value: string } | undefined;

  if (!seededRow || seededRow.value !== "1") {
    const seedTx = db.transaction(() => {
      if (seedDemoEnabled) {
        seedDatabase(db);
      }
      db.prepare(
        "INSERT OR REPLACE INTO app_settings (key, value) VALUES ('seeded', '1')"
      ).run();
      db.prepare(
        "INSERT OR IGNORE INTO app_settings (key, value) VALUES ('simulator_enabled', 'false')"
      ).run();
    });
    seedTx();
  }

  const seededV2Row = db
    .prepare("SELECT value FROM app_settings WHERE key = 'seeded_v2'")
    .get() as { value: string } | undefined;

  if (!seededV2Row || seededV2Row.value !== "1") {
    const seedV2Tx = db.transaction(() => {
      if (seedDemoEnabled) {
        seedV2Defaults(db);
      } else {
        const insertSettingIgnore = db.prepare(
          "INSERT OR IGNORE INTO app_settings (key, value) VALUES (?, ?)"
        );
        insertSettingIgnore.run("retention_days", "30");
        insertSettingIgnore.run("retention_auto_enabled", "true");
        insertSettingIgnore.run("require_api_key", "true");
      }
      db.prepare(
        "INSERT OR REPLACE INTO app_settings (key, value) VALUES ('seeded_v2', '1')"
      ).run();
    });
    seedV2Tx();
  }

  db.prepare("DELETE FROM api_keys WHERE key_prefix = 'lw_live_seed'").run();

  restrictSqlitePermissions(dbPath);

  return db;
}

export function getDb(): Database.Database {
  if (!globalThis.__labwatchDb) {
    globalThis.__labwatchDb = initDatabase();
  }
  return globalThis.__labwatchDb;
}

export function getSetting(key: string, fallback = ""): string {
  const db = getDb();
  const row = db
    .prepare("SELECT value FROM app_settings WHERE key = ?")
    .get(key) as { value: string } | undefined;
  return row ? row.value : fallback;
}

export function setSetting(key: string, value: string): void {
  const db = getDb();
  db.prepare(
    "INSERT OR REPLACE INTO app_settings (key, value) VALUES (?, ?)"
  ).run(key, value);
}
