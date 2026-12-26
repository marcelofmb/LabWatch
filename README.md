# LabWatch

**LabWatch** is a self-hosted Home Lab & Linux Security Monitoring Dashboard built with Next.js (App Router), TypeScript, Tailwind CSS, Recharts, Lucide React, SQLite (`better-sqlite3`), and a standalone zero-dependency Python 3 collector agent (`agent/collector.py`).

## Features

- **Home Lab Overview (`/`)**: Top KPI cards (Failed SSH 24h, UFW Blocked 24h, Unhealthy Containers, Unexpected Open Ports), 24h stacked bar/area threat chart, host status panel, and a filterable Live Security Event Feed with inline status triage (`Open` / `Acknowledged` / `Resolved`).
- **SSH & Auth Monitor (`/ssh`)**: Parses `/var/log/auth.log` events (failed vs. accepted logins, invalid usernames, `sudo` escalations), top attacking IPs, and one-click copy-pasteable `sudo ufw deny from <IP>` and Fail2Ban commands.
- **UFW Firewall Monitor (`/firewall`)**: Tracks `UFW BLOCK` and `UFW ALLOW` events with Top Targeted Ports, Top Blocked IPs, protocol/action filters, and quick UFW deny rules.
- **Docker & Open Ports Monitor (`/infrastructure`)**: Monitors container status (`running`, `restarting`, `exited`), CPU/RAM usage, `privileged` mode and `0.0.0.0` exposure flags, plus `ss -tulnp` listening port drift detection (`Expected` vs. `Unexpected`) with baseline approve/revoke actions.
- **Host Topology & Attack Map (`/topology`)**: Interactive SVG network graph linking monitored Linux hosts, exposed Docker containers, and attacking source IPs with severity-colored edges and a slide-over inspection drawer.
- **Detection Rules & Alerting (`/rules`)**: Configurable threshold rules (SSH bursts, unexpected ports, Docker restart loops, UFW floods) with SSRF-protected Discord, Slack, and generic JSON webhooks plus delivery logs.
- **Settings, Retention & Exports (`/settings`)**: Log retention pruning, approved port baseline management, scoped collector API key creation/revocation, CSV/JSON log exports (with spreadsheet formula neutralization), and a `Cmd/Ctrl + K` command palette.
- **Ingestion API & Simulator**: `POST /api/ingest` accepts structured JSON telemetry batches (`ssh`, `ufw`, `docker`, `ports`) with required fail-closed `X-API-Key` authentication (master key or scoped collector keys). Toggle **Simulate Home Lab Traffic: ON/OFF** in the top navigation bar to generate realistic live events before connecting real hosts.

## Tech Stack

- **Frontend:** Next.js 16 (App Router), React 19, TypeScript, Tailwind CSS v4, Lucide React, Recharts
- **Backend & Storage:** Next.js Route Handlers + SQLite via `better-sqlite3` (`./data/labwatch.db` auto-created with `0700`/`0600` permissions)
- **Collector Agent:** Python 3 stdlib only (`agent/collector.py`)

## Docker Deployment (`<YOUR_SERVER_IP>:9090`)

Deploy the dashboard on your Docker server so it listens at `http://<YOUR_SERVER_IP>:9090` with a persistent SQLite volume (`labwatch_data`).

1. Configure environment variables (required):
   ```bash
   cp .env.example .env
   # Defaults: LABWATCH_BIND_IP=127.0.0.1, LABWATCH_PORT=9090, LABWATCH_HOSTNAME=docker-srv01
   # Set LABWATCH_BIND_IP=<YOUR_SERVER_IP> for trusted LAN access (or keep 127.0.0.1 behind a reverse proxy)
   # Required: generate LABWATCH_API_KEY (e.g. openssl rand -hex 32)
   # Optional: set LABWATCH_SEED_DEMO=false on a fresh database to start without demo hosts/events/alerts
   # Optional: set LABWATCH_TRUST_PROXY=true ONLY behind a trusted reverse proxy setting X-Forwarded-* headers
   ```

2. Build and start the dashboard:
   ```bash
   docker compose up -d --build
   ```
   Open `http://<YOUR_SERVER_IP>:9090`.

3. **Optional — also monitor the Docker host itself:**
   Start the containerized collector sidecar (`network_mode: host`, `pid: host`, read-only `/var/run/docker.sock` and `/var/log`):
   ```bash
   docker compose --profile agent up -d --build
   ```

> **Note:** If port `9090` is already in use on `<YOUR_SERVER_IP>` (for example by Cockpit or Prometheus), change `LABWATCH_PORT` in `.env` (e.g., `LABWATCH_PORT=9091`) and re-run `docker compose up -d`.
>
> **Ubuntu Snap Docker:** If `labwatch` fails with `exec /usr/local/bin/docker-entrypoint.sh: operation not permitted`, set `LABWATCH_NO_NEW_PRIVILEGES=false` in `.env` and re-run `docker compose up -d`. (Snap Docker's AppArmor confinement conflicts with `no-new-privileges:true`; running `agent/collector.py` via `systemd` directly on the host is also recommended over `--profile agent` on Snap Docker.)

## Local Development (Without Docker)

1. Install dependencies (under npm 12, approve `better-sqlite3`'s native build script if prompted):
   ```bash
   npm install
   # If npm blocks install scripts:
   # npm install-scripts approve better-sqlite3 && npm rebuild better-sqlite3
   ```

2. Configure a required API key:
   ```bash
   cp .env.example .env
   # Required: set LABWATCH_API_KEY=$(openssl rand -hex 32) to unlock the UI and API routes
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

Authentication is **always required and fails closed** when `LABWATCH_API_KEY` is unset or blank. Send the matching `X-API-Key` header using either `LABWATCH_API_KEY` or a scoped collector key generated in `/settings` (scoped collector keys are accepted exclusively on `POST /api/ingest`).

All API routes apply rate limiting, bounded request body caps (`1 MiB` on `/api/ingest`, `128 KiB` on admin routes), strict Zod schemas, CSRF origin checks on cookie-authenticated mutations (including login/logout), and security headers (`CSP`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`).

```bash
curl -X POST http://<YOUR_SERVER_IP>:9090/api/ingest \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $LABWATCH_API_KEY" \
  -d '{
    "hostname": "ubuntu-lab01",
    "ip_address": "192.0.2.40",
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
   LABWATCH_URL=http://<YOUR_SERVER_IP>:9090
   LABWATCH_API_KEY=<YOUR_API_KEY>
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

   # Recommended: create a dedicated service user (`labwatch`) with `adm` and `docker` group membership
   # instead of root where permitted by your log/socket permissions:
   # User=labwatch
   # SupplementaryGroups=adm docker systemd-journal
   User=root
   NoNewPrivileges=yes
   PrivateTmp=yes
   ProtectHome=yes
   ProtectControlGroups=yes
   ProtectKernelTunables=yes
   ProtectKernelModules=yes
   ProtectSystem=strict
   ReadOnlyPaths=/var/log
   ReadWritePaths=/var/lib/labwatch
   UMask=0077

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
* * * * * LABWATCH_URL=http://<YOUR_SERVER_IP>:9090 LABWATCH_API_KEY=<YOUR_API_KEY> HOSTNAME=$(hostname) /usr/bin/python3 /opt/labwatch/collector.py --once >> /var/log/labwatch-collector.log 2>&1
```

## Security & License

- See [SECURITY_AUDIT.md](SECURITY_AUDIT.md) for the full-stack security review and remediation log (14 findings addressed).
- Released under the [MIT License](LICENSE).
