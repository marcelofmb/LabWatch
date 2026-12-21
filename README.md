# LabWatch

**LabWatch** is a self-hosted Home Lab & Linux Security Monitoring Dashboard built with Next.js (App Router), TypeScript, Tailwind CSS, Recharts, Lucide React, SQLite (`better-sqlite3`), and a standalone zero-dependency Python 3 collector agent (`agent/collector.py`).

## Features

- **Home Lab Overview (`/`)**: Top KPI cards (Failed SSH 24h, UFW Blocked 24h, Unhealthy Containers, Unexpected Open Ports), 24h stacked bar/area threat chart, host status panel, and a filterable Live Security Event Feed with inline status triage (`Open` / `Acknowledged` / `Resolved`).
- **SSH & Auth Monitor (`/ssh`)**: Parses `/var/log/auth.log` events (failed vs. accepted logins, invalid usernames, `sudo` escalations), top attacking IPs, and one-click copy-pasteable `sudo ufw deny from <IP>` and Fail2Ban commands.
- **UFW Firewall Monitor (`/firewall`)**: Tracks `UFW BLOCK` and `UFW ALLOW` events with Top Targeted Ports, Top Blocked IPs, protocol/action filters, and quick UFW deny rules.
- **Docker & Open Ports Monitor (`/infrastructure`)**: Monitors container status (`running`, `restarting`, `exited`), CPU/RAM usage, `privileged` mode and `0.0.0.0` exposure flags, plus `ss -tulnp` listening port drift detection (`Expected` vs. `Unexpected`) with baseline approve/revoke actions.
- **Ingestion API & Simulator**: `POST /api/ingest` accepts structured JSON telemetry batches (`ssh`, `ufw`, `docker`, `ports`) with optional `X-API-Key` auth. Toggle **Simulate Home Lab Traffic: ON/OFF** in the top navigation bar to generate realistic live events before connecting real hosts.

## Tech Stack

- **Frontend:** Next.js 16 (App Router), React 19, TypeScript, Tailwind CSS v4, Lucide React, Recharts
- **Backend & Storage:** Next.js Route Handlers + SQLite via `better-sqlite3` (`./data/labwatch.db` auto-created and seeded on first request)
- **Collector Agent:** Python 3 stdlib only (`agent/collector.py`)

## Docker Deployment (`192.168.178.31:9090`)

Deploy the dashboard on your Docker server so it listens at `http://192.168.178.31:9090` with a persistent SQLite volume (`labwatch_data`).

1. (Optional) Configure environment variables:
   ```bash
   cp .env.example .env
   # Defaults: LABWATCH_PORT=9090, LABWATCH_HOSTNAME=docker-srv01
   # Set LABWATCH_API_KEY=<your-secret> to protect POST /api/ingest
   ```

2. Build and start the dashboard:
   ```bash
   docker compose up -d --build
   ```
   Open [http://192.168.178.31:9090](http://192.168.178.31:9090).

3. **Optional — also monitor the Docker host itself:**
   Start the containerized collector sidecar (`network_mode: host`, `pid: host`, read-only `/var/run/docker.sock` and `/var/log`):
   ```bash
   docker compose --profile agent up -d --build
   ```

> **Note:** If port `9090` is already in use on `192.168.178.31` (for example by Cockpit or Prometheus), change `LABWATCH_PORT` in `.env` (e.g., `LABWATCH_PORT=9091`) and re-run `docker compose up -d`.

## Local Development (Without Docker)

1. Install dependencies (under npm 12, approve `better-sqlite3`'s native build script if prompted):
   ```bash
   npm install
   # If npm blocks install scripts:
   # npm install-scripts approve better-sqlite3 && npm rebuild better-sqlite3
   ```

2. (Optional) Configure an ingestion API key:
   ```bash
   cp .env.example .env
   # Set LABWATCH_API_KEY=<your-secret> to protect POST /api/ingest
   ```

3. Run the development server:
   ```bash
   npm run dev
   ```
   Open [http://localhost:3000](http://localhost:3000).

   For production:
   ```bash
   npm run build
   npm start
   ```

## Ingestion API (`POST /api/ingest`)

If `LABWATCH_API_KEY` is set in `.env`, send the matching `X-API-Key` header.

```bash
curl -X POST http://192.168.178.31:9090/api/ingest \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $LABWATCH_API_KEY" \
  -d '{
    "hostname": "ubuntu-lab01",
    "ip_address": "192.168.178.40",
    "os_info": "Ubuntu 24.04.1 LTS",
    "ssh": [
      {
        "event_type": "failed_password",
        "username": "root",
        "source_ip": "203.0.113.77",
        "port": 44211
      }
    ],
    "ufw": [
      {
        "action": "BLOCK",
        "interface_in": "eth0",
        "source_ip": "203.0.113.88",
        "dest_port": 2375,
        "protocol": "TCP"
      }
    ],
    "docker": [
      {
        "container_id": "abc123def456",
        "name": "nginx-proxy",
        "image": "nginx:alpine",
        "status": "running",
        "uptime_seconds": 3600,
        "cpu_percent": 1.2,
        "mem_usage_mb": 42,
        "mem_limit_mb": 256,
        "ports": ["0.0.0.0:8080->80/tcp"],
        "privileged": false
      }
    ],
    "ports": [
      {
        "protocol": "tcp",
        "bind_address": "0.0.0.0",
        "port": 4444,
        "process_name": "ncat",
        "pid": 1923
      }
    ]
  }'
```

Single-type payloads (`{ "hostname": "...", "type": "ssh" | "ufw" | "docker" | "ports", "events": [...] }`) are also accepted.

## Deploying `agent/collector.py` on Linux Hosts

`agent/collector.py` requires only Python 3.8+ standard library modules (no `pip install`).

### Test run (dry run)

```bash
python3 agent/collector.py --once --dry-run --state-file /tmp/labwatch-state.json
```

### Run via `systemd` (recommended)

1. Copy files onto the target Ubuntu/Debian host:
   ```bash
   sudo mkdir -p /opt/labwatch /etc/labwatch /var/lib/labwatch
   sudo cp agent/collector.py /opt/labwatch/collector.py
   sudo chmod +x /opt/labwatch/collector.py
   sudo cp agent/collector.env.example /etc/labwatch/collector.env
   sudo chmod 600 /etc/labwatch/collector.env
   ```

2. Edit `/etc/labwatch/collector.env`:
   ```env
   LABWATCH_URL=http://192.168.178.31:9090
   LABWATCH_API_KEY=your-secret-if-enabled
   HOSTNAME=docker-srv01
   LABWATCH_INTERVAL=30
   ```

3. Install `/etc/systemd/system/labwatch-collector.service` (also provided in `agent/labwatch-collector.service`):
   ```ini
   [Unit]
   Description=LabWatch Linux Security Telemetry Collector
   After=network-online.target docker.service
   Wants=network-online.target

   [Service]
   Type=simple
   EnvironmentFile=/etc/labwatch/collector.env
   ExecStart=/usr/bin/python3 /opt/labwatch/collector.py
   Restart=on-failure
   RestartSec=10
   StandardOutput=journal
   StandardError=journal
   User=root

   [Install]
   WantedBy=multi-user.target
   ```

4. Enable and start the service:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now labwatch-collector
   sudo journalctl -u labwatch-collector -f
   ```

### Alternative: run via `cron`

```cron
* * * * * LABWATCH_URL=http://192.168.178.31:9090 LABWATCH_API_KEY=secret HOSTNAME=$(hostname) /usr/bin/python3 /opt/labwatch/collector.py --once >> /var/log/labwatch-collector.log 2>&1
```
