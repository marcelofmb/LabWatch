#!/usr/bin/env python3
"""
LabWatch lightweight Linux telemetry collector agent.

Uses only the Python 3 standard library (zero pip dependencies) to collect:
  - /var/log/auth.log (SSH failures, invalid users, accepted logins, sudo events)
  - /var/log/ufw.log  (UFW BLOCK / UFW ALLOW firewall events)
  - docker ps / inspect / stats (container status, exposed ports, privileged mode)
  - ss -tulnp         (current listening TCP/UDP ports)

Posts structured JSON batches to POST {LABWATCH_URL}/api/ingest.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

MAX_LOG_LINE_LEN = 4096
MAX_LINES_PER_FILE = 5000
MAX_CMD_OUTPUT_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_RAW_LOG_STORED = 2048

_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
SAFE_CONTAINER_ID_RE = re.compile(r"^[a-fA-F0-9]{12,64}$")
SAFE_PROTO_RE = re.compile(r"^[A-Za-z0-9]{1,16}$")

# Syslog and ISO-8601 timestamp prefixes
SYSLOG_TS_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
)
ISO_TS_RE = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+"
)

# SSH / auth.log patterns (bounded quantifiers, evaluated only on bounded/pre-filtered lines)
FAILED_PW_RE = re.compile(
    r"Failed (?P<method>password|keyboard-interactive/pam) for (?P<invalid>invalid user )?(?P<user>\S{1,128}) from (?P<ip>\S{1,128}) port (?P<port>\d{1,5})"
)
INVALID_USER_RE = re.compile(
    r"Invalid user (?P<user>\S{0,128}) from (?P<ip>\S{1,128}) port (?P<port>\d{1,5})"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>\S{1,64}) for (?P<user>\S{1,128}) from (?P<ip>\S{1,128}) port (?P<port>\d{1,5})"
)
# Linear-time sudo prefix matcher (COMMAND= extracted via str.find after prefix match)
SUDO_PREFIX_RE = re.compile(r"sudo(?:\[\d+\])?:\s+(?P<user>[^:\s]{1,64})\s*:")

# UFW patterns
UFW_ACTION_RE = re.compile(r"\[UFW\s+(?P<action>BLOCK|ALLOW|LIMIT|AUDIT)\]")
UFW_KV_RE = re.compile(r"(?P<key>IN|OUT|SRC|DST|SPT|DPT|PROTO)=(?P<val>\S{0,128})")

# ss -tulnp process extraction
SS_PROC_RE = re.compile(r'\("(?P<name>[^"]{1,64})",pid=(?P<pid>\d{1,10})')
DOCKER_MEM_RE = re.compile(r"(?P<val>[0-9]+(?:\.[0-9]+)?)\s*(?P<unit>[KMGTP]?i?B)", re.IGNORECASE)

MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

_STOP_REQUESTED = False


def _handle_signal(signum: int, _frame: Any) -> None:
    global _STOP_REQUESTED
    _STOP_REQUESTED = True
    print(f"[labwatch-agent] Received signal {signum}, shutting down...", flush=True)


def sanitize_text(value: str, max_len: int = MAX_LOG_LINE_LEN) -> str:
    """Strip NUL and control characters and cap string length."""
    cleaned = _CTRL_CHARS_RE.sub("", value)
    if len(cleaned) > max_len:
        return cleaned[:max_len]
    return cleaned


def is_valid_ip(value: str) -> bool:
    """Validate IPv4/IPv6 literal (stripping optional bracket/zone suffix)."""
    candidate = value.strip()
    if not candidate or len(candidate) > 64:
        return False
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _safe_port(raw: Any, *, allow_zero: bool = False) -> int | None:
    try:
        port = int(raw)
    except (TypeError, ValueError):
        return None
    min_port = 0 if allow_zero else 1
    if port < min_port or port > 65535:
        return None
    return port


def validate_collector_url(raw_url: str) -> str:
    """Ensure LABWATCH_URL / --url uses strictly http:// or https:// with a valid host."""
    cleaned = sanitize_text(raw_url.strip(), 1024)
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Collector URL must be a valid http:// or https:// URL")
    if parsed.username or parsed.password:
        raise ValueError("Collector URL must not embed username/password credentials")
    return cleaned.rstrip("/")


def parse_log_timestamp(line: str, year: int | None = None) -> str:
    """Parse an ISO-8601 or traditional syslog timestamp prefix to UTC ISO string."""
    iso_match = ISO_TS_RE.match(line)
    if iso_match:
        raw = iso_match.group("iso")
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            parsed = dt.datetime.fromisoformat(raw)
            return parsed.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            pass

    sys_match = SYSLOG_TS_RE.match(line)
    if sys_match:
        now = dt.datetime.now(dt.timezone.utc)
        target_year = year if year is not None else now.year
        month = MONTHS.get(sys_match.group("month"), now.month)
        day = int(sys_match.group("day"))
        hh, mm, ss = (int(p) for p in sys_match.group("time").split(":"))
        try:
            parsed = dt.datetime(target_year, month, day, hh, mm, ss, tzinfo=dt.timezone.utc)
            if year is None and parsed > now + dt.timedelta(days=2):
                parsed = parsed.replace(year=target_year - 1)
            return parsed.isoformat().replace("+00:00", "Z")
        except ValueError:
            pass

    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def parse_auth_log_line(line: str, year: int | None = None) -> dict[str, Any] | None:
    """Parse a single /var/log/auth.log line into a structured SSH/sudo event."""
    text = sanitize_text(line.strip(), MAX_LOG_LINE_LEN)
    if not text:
        return None

    timestamp = parse_log_timestamp(text, year=year)
    raw_stored = text[:MAX_RAW_LOG_STORED]

    if "Failed " in text:
        failed = FAILED_PW_RE.search(text)
        if failed:
            src_ip = failed.group("ip")
            port = _safe_port(failed.group("port"), allow_zero=False)
            if not is_valid_ip(src_ip) or port is None:
                return None
            user = sanitize_text(failed.group("user"), 64)
            is_invalid = bool(failed.group("invalid"))
            return {
                "timestamp": timestamp,
                "event_type": "invalid_user" if is_invalid else "failed_password",
                "username": user,
                "source_ip": src_ip,
                "port": port,
                "auth_method": sanitize_text(failed.group("method"), 64),
                "command": "",
                "raw_log": raw_stored,
                "severity": "High" if user in ("root", "admin", "ubuntu") else "Medium",
            }

    if "Invalid user " in text:
        invalid = INVALID_USER_RE.search(text)
        if invalid:
            src_ip = invalid.group("ip")
            port = _safe_port(invalid.group("port"), allow_zero=False)
            if not is_valid_ip(src_ip) or port is None:
                return None
            user = sanitize_text(invalid.group("user") or "unknown", 64)
            return {
                "timestamp": timestamp,
                "event_type": "invalid_user",
                "username": user,
                "source_ip": src_ip,
                "port": port,
                "auth_method": "unknown",
                "command": "",
                "raw_log": raw_stored,
                "severity": "High" if user in ("root", "admin") else "Medium",
            }

    if "Accepted " in text:
        accepted = ACCEPTED_RE.search(text)
        if accepted:
            src_ip = accepted.group("ip")
            port = _safe_port(accepted.group("port"), allow_zero=False)
            if not is_valid_ip(src_ip) or port is None:
                return None
            method = sanitize_text(accepted.group("method").lower(), 64)
            event_type = "accepted_publickey" if "publickey" in method else "accepted_password"
            return {
                "timestamp": timestamp,
                "event_type": event_type,
                "username": sanitize_text(accepted.group("user"), 64),
                "source_ip": src_ip,
                "port": port,
                "auth_method": method,
                "command": "",
                "raw_log": raw_stored,
                "severity": "Healthy" if event_type == "accepted_publickey" else "Low",
            }

    if "sudo" in text and "COMMAND=" in text:
        sudo_prefix = SUDO_PREFIX_RE.search(text)
        if sudo_prefix:
            cmd_idx = text.find("COMMAND=", sudo_prefix.end())
            if cmd_idx != -1:
                cmd = sanitize_text(text[cmd_idx + len("COMMAND=") :].strip(), 1024)
                if cmd:
                    return {
                        "timestamp": timestamp,
                        "event_type": "sudo_escalation",
                        "username": sanitize_text(sudo_prefix.group("user"), 64),
                        "source_ip": "local",
                        "port": 0,
                        "auth_method": "sudo",
                        "command": cmd,
                        "raw_log": raw_stored,
                        "severity": "Medium",
                    }

    return None


def parse_ufw_log_line(line: str, year: int | None = None) -> dict[str, Any] | None:
    """Parse a single /var/log/ufw.log line into a structured UFW event."""
    text = sanitize_text(line.strip(), MAX_LOG_LINE_LEN)
    if not text or "[UFW " not in text:
        return None

    action_match = UFW_ACTION_RE.search(text)
    if not action_match:
        return None

    raw_action = action_match.group("action").upper()
    action = "ALLOW" if raw_action == "ALLOW" else "BLOCK"

    fields: dict[str, str] = {}
    for match in UFW_KV_RE.finditer(text):
        fields[match.group("key")] = match.group("val")

    src_ip = fields.get("SRC", "")
    if not is_valid_ip(src_ip):
        return None

    raw_dst = fields.get("DST", "")
    dst_ip = raw_dst if (raw_dst and is_valid_ip(raw_dst)) else ""

    raw_proto = (fields.get("PROTO", "TCP") or "TCP").upper()
    proto = raw_proto if SAFE_PROTO_RE.match(raw_proto) else "OTHER"

    src_port = _safe_port(fields.get("SPT", "0"), allow_zero=True)
    dst_port = _safe_port(fields.get("DPT", "0"), allow_zero=True)

    return {
        "timestamp": parse_log_timestamp(text, year=year),
        "action": action,
        "interface_in": sanitize_text(fields.get("IN", ""), 32),
        "interface_out": sanitize_text(fields.get("OUT", ""), 32),
        "source_ip": src_ip,
        "dest_ip": dst_ip,
        "source_port": src_port if src_port is not None else 0,
        "dest_port": dst_port if dst_port is not None else 0,
        "protocol": proto,
        "raw_log": text[:MAX_RAW_LOG_STORED],
    }


def _split_addr_port(local_addr: str) -> tuple[str, int] | None:
    """Split ss Local Address:Port into (bind_address, port)."""
    addr = sanitize_text(local_addr.strip(), 128)
    if not addr:
        return None

    if addr.startswith("["):
        # IPv6 bracketed format: [::]:443 or [::1]:5432
        end = addr.rfind("]:")
        if end == -1:
            return None
        host = addr[: end + 1]
        port_str = addr[end + 2 :]
    else:
        host, sep, port_str = addr.rpartition(":")
        if not sep:
            return None
        # Normalize unbracketed IPv6 wildcard such as :: or fe80::1
        if ":" in host:
            host = f"[{host}]"
        elif host == "*":
            host = "0.0.0.0"

    # Strip interface scope suffix on link-local/loopback addresses (e.g. 127.0.0.53%lo)
    if "%" in host:
        trimmed = host.split("%", 1)[0]
        if host.startswith("[") and not trimmed.endswith("]"):
            trimmed += "]"
        host = trimmed

    if not is_valid_ip(host):
        return None

    port = _safe_port(port_str, allow_zero=False)
    if port is None:
        return None

    return host or "0.0.0.0", port


def parse_ss_output(text: str) -> list[dict[str, Any]]:
    """Parse `ss -tulnp` or `ss -tulnpH` output into listening port records."""
    ports: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()

    for raw_line in text.splitlines():
        line = sanitize_text(raw_line.strip(), MAX_LOG_LINE_LEN)
        if not line or line.startswith("Netid"):
            continue

        parts = line.split()
        if len(parts) < 5:
            continue

        proto = parts[0].lower()
        if proto not in ("tcp", "udp", "tcp6", "udp6"):
            continue
        proto_norm = "tcp" if proto.startswith("tcp") else "udp"

        state = parts[1].upper()
        if proto_norm == "tcp" and state not in ("LISTEN",):
            continue
        if proto_norm == "udp" and state not in ("UNCONN", "LISTEN"):
            continue

        local_addr = parts[4]
        parsed_addr = _split_addr_port(local_addr)
        if not parsed_addr:
            continue
        bind_address, port = parsed_addr

        key = (proto_norm, bind_address, port)
        if key in seen:
            continue
        seen.add(key)

        process_name = "unknown"
        pid = 0
        proc_match = SS_PROC_RE.search(line)
        if proc_match:
            process_name = sanitize_text(proc_match.group("name"), 64) or "unknown"
            try:
                pid = max(0, int(proc_match.group("pid")))
            except ValueError:
                pid = 0

        ports.append(
            {
                "protocol": proto_norm,
                "bind_address": bind_address,
                "port": port,
                "process_name": process_name,
                "pid": pid,
            }
        )

    return ports


def _run_cmd(args: list[str], timeout: int = 10) -> str | None:
    if not args or not all(isinstance(arg, str) and arg and "\x00" not in arg for arg in args):
        return None
    safe_env = {
        "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "LC_ALL": "C",
    }
    if "DOCKER_HOST" in os.environ:
        safe_env["DOCKER_HOST"] = os.environ["DOCKER_HOST"]

    try:
        proc = subprocess.run(
            args,
            shell=False,
            env=safe_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            return None
        if len(proc.stdout.encode("utf-8", errors="replace")) > MAX_CMD_OUTPUT_BYTES:
            return proc.stdout[:MAX_CMD_OUTPUT_BYTES]
        return proc.stdout
    except (FileNotFoundError, PermissionError, subprocess.SubprocessError):
        return None


def collect_listening_ports() -> tuple[list[dict[str, Any]], bool]:
    """Collect listening ports via `ss -tulnpH` (fallback `ss -tulnp`)."""
    out = _run_cmd(["ss", "-tulnpH"])
    if out is None:
        out = _run_cmd(["ss", "-tulnp"])
    if out is None:
        return [], False
    return parse_ss_output(out), True


def _parse_mem_to_mb(token: str) -> float:
    match = DOCKER_MEM_RE.search(token.strip())
    if not match:
        return 0.0
    val = float(match.group("val"))
    unit = match.group("unit").lower()
    factors = {
        "b": 1 / (1024 * 1024),
        "kb": 1 / 1000,
        "kib": 1 / 1024,
        "mb": 1.0,
        "mib": 1.0,
        "gb": 1000.0,
        "gib": 1024.0,
        "tb": 1_000_000.0,
        "tib": 1_048_576.0,
    }
    return round(val * factors.get(unit, 1.0), 1)


def _format_docker_ports(ports_map: dict[str, Any] | None) -> list[str]:
    if not isinstance(ports_map, dict):
        return []
    result: list[str] = []
    for container_port, bindings in ports_map.items():
        if not bindings:
            continue
        for binding in bindings:
            host_ip = binding.get("HostIp") or "0.0.0.0"
            host_port = binding.get("HostPort") or ""
            if host_port:
                result.append(f"{host_ip}:{host_port}->{container_port}")
    return sorted(set(result))


def _parse_iso_uptime_seconds(started_at: str | None) -> int:
    if not started_at or started_at.startswith("0001-01-01"):
        return 0
    raw = started_at.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    # Truncate nanoseconds to microseconds for Python fromisoformat compatibility
    if "." in raw:
        prefix, rest = raw.split(".", 1)
        frac = ""
        tz = ""
        for idx, ch in enumerate(rest):
            if ch in "+-":
                frac = rest[:idx]
                tz = rest[idx:]
                break
        else:
            frac = rest
        raw = f"{prefix}.{frac[:6]}{tz}"
    try:
        started = dt.datetime.fromisoformat(raw).astimezone(dt.timezone.utc)
        delta = (dt.datetime.now(dt.timezone.utc) - started).total_seconds()
        return max(0, int(delta))
    except ValueError:
        return 0


def collect_docker_containers() -> tuple[list[dict[str, Any]], bool]:
    """Collect container status, ports, privileged mode, and resource metrics."""
    ps_out = _run_cmd(["docker", "ps", "-a", "--no-trunc", "--format", "{{json .}}"], timeout=10)
    if ps_out is None:
        return [], False

    ps_rows: list[dict[str, Any]] = []
    for line in ps_out.splitlines()[:500]:
        line = line.strip()
        if not line:
            continue
        try:
            ps_rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue

    if not ps_rows:
        return [], True

    ids = [
        str(row.get("ID", "")).strip()
        for row in ps_rows
        if SAFE_CONTAINER_ID_RE.match(str(row.get("ID", "")).strip())
    ]
    inspect_by_id: dict[str, dict[str, Any]] = {}
    if ids:
        insp_out = _run_cmd(["docker", "inspect", "--", *ids], timeout=15)
        if insp_out:
            try:
                for item in json.loads(insp_out):
                    cid = str(item.get("Id", "")).strip()
                    if cid:
                        inspect_by_id[cid] = item
            except json.JSONDecodeError:
                pass

    stats_by_id: dict[str, dict[str, Any]] = {}
    stats_out = _run_cmd(["docker", "stats", "--no-stream", "--format", "{{json .}}"], timeout=15)
    if stats_out:
        for line in stats_out.splitlines()[:500]:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
                cid = str(row.get("ID", "")).strip()
                if cid:
                    stats_by_id[cid] = row
            except json.JSONDecodeError:
                continue

    containers: list[dict[str, Any]] = []
    for ps in ps_rows:
        full_id = str(ps.get("ID", "")).strip()
        if not SAFE_CONTAINER_ID_RE.match(full_id):
            continue
        short_id = full_id[:12]
        insp = inspect_by_id.get(full_id, {})
        state_obj = insp.get("State", {}) if isinstance(insp, dict) else {}
        host_cfg = insp.get("HostConfig", {}) if isinstance(insp, dict) else {}
        net_settings = insp.get("NetworkSettings", {}) if isinstance(insp, dict) else {}

        raw_status = sanitize_text(
            str(state_obj.get("Status") or ps.get("State") or "unknown").lower(), 32
        )
        privileged = bool(host_cfg.get("Privileged", False))
        ports = _format_docker_ports(net_settings.get("Ports"))
        if not ports and ps.get("Ports"):
            ports = [
                sanitize_text(p.strip(), 128)
                for p in str(ps["Ports"]).split(",")
                if p.strip()
            ][:64]
        else:
            ports = [sanitize_text(p, 128) for p in ports[:64]]

        stats = stats_by_id.get(short_id) or stats_by_id.get(full_id) or {}
        cpu_str = str(stats.get("CPUPerc", "0")).replace("%", "").strip()
        try:
            cpu_percent = max(0.0, round(float(cpu_str), 2))
        except ValueError:
            cpu_percent = 0.0

        mem_usage_mb = 0.0
        mem_limit_mb = 0.0
        mem_raw = str(stats.get("MemUsage", ""))
        if "/" in mem_raw:
            used_part, limit_part = mem_raw.split("/", 1)
            mem_usage_mb = max(0.0, _parse_mem_to_mb(used_part))
            mem_limit_mb = max(0.0, _parse_mem_to_mb(limit_part))

        uptime_sec = _parse_iso_uptime_seconds(state_obj.get("StartedAt")) if raw_status == "running" else 0
        raw_name = str(insp.get("Name") or ps.get("Names") or short_id).lstrip("/")
        name = sanitize_text(raw_name, 128) or short_id
        image = sanitize_text(
            str(ps.get("Image") or insp.get("Config", {}).get("Image", "unknown")), 256
        )

        containers.append(
            {
                "container_id": short_id,
                "name": name,
                "image": image or "unknown",
                "status": raw_status or "unknown",
                "state_detail": sanitize_text(str(ps.get("Status") or raw_status), 128),
                "uptime_seconds": uptime_sec,
                "cpu_percent": cpu_percent,
                "mem_usage_mb": mem_usage_mb,
                "mem_limit_mb": mem_limit_mb,
                "ports": ports,
                "privileged": privileged,
            }
        )

    return containers, True


def load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def save_state(path: Path, state: dict[str, Any]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
        tmp_path = path.with_name(f".{path.name}.tmp.{os.getpid()}")
        payload = json.dumps(state, indent=2)
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload.encode("utf-8"))
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        finally:
            os.close(fd)
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except OSError as exc:
        print(f"[labwatch-agent] Warning: unable to persist state file {path}: {exc}", file=sys.stderr)


def read_new_lines(
    log_path: str,
    state: dict[str, Any],
    max_initial_bytes: int = 65536,
    max_lines: int = MAX_LINES_PER_FILE,
) -> list[str]:
    """Safely read bounded appended lines from a regular log file across rotation/truncation."""
    if not log_path:
        return []
    try:
        st = os.stat(log_path)
    except OSError:
        return []

    if not stat.S_ISREG(st.st_mode):
        return []

    entry = state.get(log_path)
    offset = 0
    if isinstance(entry, dict) and entry.get("inode") == st.st_ino:
        saved_offset = int(entry.get("offset", 0))
        offset = saved_offset if 0 <= saved_offset <= st.st_size else 0
    else:
        # On first sight or rotation, tail only the recent window if file is large
        offset = max(0, st.st_size - max_initial_bytes)

    lines: list[str] = []
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as handle:
            if offset > 0:
                handle.seek(offset)
                # Discard partial line when starting mid-file on first sight
                if not isinstance(entry, dict) or entry.get("inode") != st.st_ino:
                    while True:
                        discard = handle.readline(MAX_LOG_LINE_LEN)
                        if not discard or discard.endswith("\n"):
                            break

            while len(lines) < max_lines:
                raw_line = handle.readline(MAX_LOG_LINE_LEN + 1)
                if not raw_line:
                    break
                if len(raw_line) > MAX_LOG_LINE_LEN and not raw_line.endswith("\n"):
                    while True:
                        extra = handle.readline(MAX_LOG_LINE_LEN)
                        if not extra or extra.endswith("\n"):
                            break
                lines.append(sanitize_text(raw_line, MAX_LOG_LINE_LEN))

            new_offset = handle.tell()
    except OSError:
        return []

    state[log_path] = {"inode": st.st_ino, "offset": new_offset}
    return lines


def detect_host_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 80))
            ip = sock.getsockname()[0]
            return ip if is_valid_ip(ip) else "127.0.0.1"
    except OSError:
        return "127.0.0.1"


def detect_os_info() -> str:
    os_release = Path("/etc/os-release")
    if os_release.exists():
        try:
            for line in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("PRETTY_NAME="):
                    return sanitize_text(line.split("=", 1)[1].strip().strip('"'), 128)
        except OSError:
            pass
    return sanitize_text(f"{os.uname().sysname} {os.uname().release}", 128)


def collect_batch(args: argparse.Namespace, state: dict[str, Any]) -> dict[str, Any]:
    ssh_events: list[dict[str, Any]] = []
    for line in read_new_lines(args.auth_log, state):
        parsed = parse_auth_log_line(line)
        if parsed:
            ssh_events.append(parsed)

    ufw_events: list[dict[str, Any]] = []
    for line in read_new_lines(args.ufw_log, state):
        parsed = parse_ufw_log_line(line)
        if parsed:
            ufw_events.append(parsed)

    docker_containers, docker_ok = collect_docker_containers()
    listening_ports, ports_ok = collect_listening_ports()

    hostname = sanitize_text(str(args.hostname).strip(), 128) or "linux-host"
    payload: dict[str, Any] = {
        "hostname": hostname,
        "ip_address": detect_host_ip(),
        "os_info": detect_os_info(),
        "full_snapshot": bool(docker_ok and ports_ok),
        "ssh": ssh_events[:500],
        "ufw": ufw_events[:500],
    }
    if docker_ok:
        payload["docker"] = docker_containers[:200]
    if ports_ok:
        payload["ports"] = listening_ports[:500]
    return payload


def build_tls_context(ca_cert: str = "") -> ssl.SSLContext:
    """Create a strict TLS SSLContext with certificate and hostname verification."""
    cafile = ca_cert.strip() or None
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


def post_batch(
    url: str,
    payload: dict[str, Any],
    api_key: str = "",
    timeout: int = 15,
    ca_cert: str = "",
) -> dict[str, Any]:
    base_url = validate_collector_url(url)
    endpoint = base_url + "/api/ingest"
    body = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "labwatch-collector/1.0",
    }
    cleaned_key = sanitize_text(api_key.strip(), 512)
    if cleaned_key:
        headers["X-API-Key"] = cleaned_key

    ssl_context = build_tls_context(ca_cert) if base_url.startswith("https://") else None
    req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout, context=ssl_context) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return {"status": resp.status, "body": raw}


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="LabWatch Linux Security Telemetry Collector")
    parser.add_argument(
        "--url",
        default=os.environ.get("LABWATCH_URL", "http://127.0.0.1:3000"),
        help="Base URL of the LabWatch dashboard (env: LABWATCH_URL)",
    )
    parser.add_argument(
        "--api-key",
        default=os.environ.get("LABWATCH_API_KEY", ""),
        help="Required X-API-Key value (env: LABWATCH_API_KEY)",
    )
    parser.add_argument(
        "--ca-cert",
        default=os.environ.get("LABWATCH_CA_CERT", ""),
        help="Optional CA certificate bundle for HTTPS verification (env: LABWATCH_CA_CERT)",
    )
    parser.add_argument(
        "--hostname",
        default=os.environ.get("HOSTNAME") or socket.gethostname(),
        help="Hostname reported to LabWatch (env: HOSTNAME)",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=int(os.environ.get("LABWATCH_INTERVAL", "30")),
        help="Collection interval in seconds when running as daemon (env: LABWATCH_INTERVAL)",
    )
    parser.add_argument(
        "--auth-log",
        default=os.environ.get("LABWATCH_AUTH_LOG", "/var/log/auth.log"),
        help="Path to auth.log (env: LABWATCH_AUTH_LOG)",
    )
    parser.add_argument(
        "--ufw-log",
        default=os.environ.get("LABWATCH_UFW_LOG", "/var/log/ufw.log"),
        help="Path to ufw.log (env: LABWATCH_UFW_LOG)",
    )
    parser.add_argument(
        "--state-file",
        default=os.environ.get("LABWATCH_STATE_FILE", "/var/lib/labwatch/collector-state.json"),
        help="Path to JSON offset state file (env: LABWATCH_STATE_FILE)",
    )
    parser.add_argument("--once", action="store_true", help="Collect and ship once, then exit")
    parser.add_argument("--dry-run", action="store_true", help="Print JSON payload instead of posting")
    return parser


def main() -> int:
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    args = build_arg_parser().parse_args()
    try:
        args.url = validate_collector_url(args.url)
    except ValueError as exc:
        print(f"[labwatch-agent] Invalid URL: {exc}", file=sys.stderr, flush=True)
        return 2

    state_path = Path(args.state_file)
    state = load_state(state_path)

    while not _STOP_REQUESTED:
        payload = collect_batch(args, state)
        if args.dry_run:
            print(json.dumps(payload, indent=2), flush=True)
            if args.once:
                return 0
        else:
            try:
                res = post_batch(
                    args.url,
                    payload,
                    api_key=args.api_key,
                    ca_cert=args.ca_cert,
                )
                save_state(state_path, state)
                print(
                    f"[labwatch-agent] Shipped telemetry for {payload['hostname']}: "
                    f"ssh={len(payload.get('ssh', []))} ufw={len(payload.get('ufw', []))} "
                    f"docker={len(payload.get('docker', []))} ports={len(payload.get('ports', []))} "
                    f"resp={res}",
                    flush=True,
                )
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", errors="replace")
                print(f"[labwatch-agent] HTTP {exc.code} from {args.url}: {detail}", file=sys.stderr, flush=True)
                if args.once:
                    return 1
            except Exception as exc:  # noqa: BLE001
                print(f"[labwatch-agent] Failed to ship telemetry to {args.url}: {exc}", file=sys.stderr, flush=True)
                if args.once:
                    return 1

        if args.once:
            return 0

        deadline = time.monotonic() + max(5, args.interval)
        while not _STOP_REQUESTED and time.monotonic() < deadline:
            time.sleep(0.5)

    return 0


if __name__ == "__main__":
    sys.exit(main())
