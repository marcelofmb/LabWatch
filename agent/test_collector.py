"""Automated security regression tests for agent/collector.py."""

from __future__ import annotations

import json
import os
import ssl
import stat
import subprocess
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import collector  # noqa: E402


def test_parse_auth_log_valid_and_malformed_lines() -> None:
    failed = collector.parse_auth_log_line(
        "Dec 21 10:15:22 lab-01 sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 44123 ssh2",
        year=2026,
    )
    assert failed is not None
    assert failed["event_type"] == "invalid_user"
    assert failed["username"] == "admin"
    assert failed["source_ip"] == "203.0.113.5"
    assert failed["port"] == 44123

    # Control characters & NUL bytes stripped; invalid IP/port rejected
    injected_ip = collector.parse_auth_log_line(
        "Dec 21 10:15:22 lab-01 sshd[1234]: Failed password for root from 203.0.113.5;id port 22 ssh2"
    )
    assert injected_ip is None

    bad_port = collector.parse_auth_log_line(
        "Dec 21 10:15:22 lab-01 sshd[1234]: Failed password for root from 203.0.113.5 port 99999 ssh2"
    )
    assert bad_port is None

    sudo_evt = collector.parse_auth_log_line(
        "Dec 21 10:16:00 lab-01 sudo: alice\x00\x1b[31m : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl status ssh"
    )
    assert sudo_evt is not None
    assert sudo_evt["event_type"] == "sudo_escalation"
    assert "\x00" not in sudo_evt["username"]
    assert "\x1b" not in sudo_evt["username"]


def test_parse_ufw_log_rejects_invalid_ip_and_sanitizes() -> None:
    valid = collector.parse_ufw_log_line(
        "2026-12-21T10:20:00Z host kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.9 DST=192.168.178.31 PROTO=TCP SPT=55555 DPT=22"
    )
    assert valid is not None
    assert valid["action"] == "BLOCK"
    assert valid["source_ip"] == "198.51.100.9"
    assert valid["dest_port"] == 22

    # Invalid source IP rejected
    assert (
        collector.parse_ufw_log_line(
            "2026-12-21T10:20:00Z host kernel: [UFW BLOCK] IN=eth0 SRC=not_an_ip DST=192.168.178.31 PROTO=TCP DPT=22"
        )
        is None
    )

    # Out-of-range ports normalized safely to 0
    weird_port = collector.parse_ufw_log_line(
        "2026-12-21T10:20:00Z host kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.9 DST=192.168.178.31 PROTO=TCP SPT=999999 DPT=80"
    )
    assert weird_port is not None
    assert weird_port["source_port"] == 0
    assert weird_port["dest_port"] == 80


def test_redos_resilience_on_crafted_sudo_line() -> None:
    adversarial = "Dec 21 10:15:22 h1 sudo: attacker : " + ("A" * 64_000)
    t0 = time.monotonic()
    res = collector.parse_auth_log_line(adversarial)
    elapsed = time.monotonic() - t0
    assert res is None
    assert elapsed < 0.1


def test_read_new_lines_handles_non_utf8_nulls_and_oversized_lines(tmp_path: Path) -> None:
    log_file = tmp_path / "auth.log"
    oversized = ("Dec 21 10:00:00 h1 sshd[1]: " + ("X" * 9000)) + " Failed password for root from 203.0.113.9 port 22\n"
    normal = "Dec 21 10:00:01 h1 sshd[2]: Accepted publickey for ops from 192.168.178.50 port 51234 ssh2\n"
    binary_garbage = b"\xff\xfe\x00Dec 21 10:00:02 h1 sshd[3]: Failed password for admin from 198.51.100.77 port 2222 ssh2\n"

    log_file.write_bytes(oversized.encode("utf-8") + normal.encode("utf-8") + binary_garbage)
    state: dict[str, object] = {}

    lines = collector.read_new_lines(str(log_file), state, max_initial_bytes=1024 * 1024)
    assert len(lines) == 3
    # Oversized first line is truncated at MAX_LOG_LINE_LEN so trailing tail does NOT forge a separate line
    assert len(lines[0]) <= collector.MAX_LOG_LINE_LEN
    assert collector.parse_auth_log_line(lines[0]) is None
    # Normal line and binary-escaped line parse safely without NULs
    assert collector.parse_auth_log_line(lines[1]) is not None
    evt2 = collector.parse_auth_log_line(lines[2])
    assert evt2 is not None
    assert "\x00" not in evt2["raw_log"]


def test_save_state_enforces_0600_permissions(tmp_path: Path) -> None:
    state_file = tmp_path / "nested" / "collector-state.json"
    collector.save_state(state_file, {"/var/log/auth.log": {"inode": 1, "offset": 42}})
    assert state_file.exists()
    mode = stat.S_IMODE(state_file.stat().st_mode)
    assert mode == 0o600
    assert json.loads(state_file.read_text(encoding="utf-8"))["/var/log/auth.log"]["offset"] == 42


def test_run_cmd_uses_shell_false_and_docker_rejects_flag_injection() -> None:
    completed = subprocess.CompletedProcess(
        args=["ss", "-tulnpH"],
        returncode=0,
        stdout='tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=101,fd=3))\n',
        stderr="",
    )
    with mock.patch("collector.subprocess.run", return_value=completed) as mock_run:
        ports, ok = collector.collect_listening_ports()
        assert ok is True
        assert len(ports) == 1
        assert ports[0]["port"] == 22
        assert mock_run.call_args.kwargs.get("shell") is False

    # Flag-injected container ID must never be forwarded to `docker inspect`
    ps_output = (
        '{"ID":"--format={{.State}}","Names":"evil","Image":"alpine","State":"running","Status":"Up"}\n'
        '{"ID":"abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890","Names":"/web","Image":"nginx","State":"running","Status":"Up"}\n'
    )
    insp_output = json.dumps(
        [
            {
                "Id": "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
                "Name": "/web",
                "State": {"Status": "running", "StartedAt": "2026-12-21T00:00:00Z"},
                "HostConfig": {"Privileged": False},
                "NetworkSettings": {"Ports": {}},
                "Config": {"Image": "nginx"},
            }
        ]
    )

    calls: list[list[str]] = []

    def fake_run_cmd(args: list[str], timeout: int = 10) -> str | None:
        calls.append(args)
        if args[:2] == ["docker", "ps"]:
            return ps_output
        if args[:2] == ["docker", "inspect"]:
            return insp_output
        return ""

    with mock.patch("collector._run_cmd", side_effect=fake_run_cmd):
        containers, ok = collector.collect_docker_containers()
        assert ok is True
        assert len(containers) == 1
        assert containers[0]["container_id"] == "abcdef123456"
        inspect_calls = [c for c in calls if c[:2] == ["docker", "inspect"]]
        assert len(inspect_calls) == 1
        assert inspect_calls[0][:3] == ["docker", "inspect", "--"]
        assert "--format={{.State}}" not in inspect_calls[0]


def test_url_validation_and_tls_verification_enabled_by_default() -> None:
    with pytest.raises(ValueError):
        collector.validate_collector_url("file:///etc/passwd")
    with pytest.raises(ValueError):
        collector.validate_collector_url("https://user:pass@labwatch.local:9090")

    fake_resp = mock.MagicMock()
    fake_resp.status = 200
    fake_resp.read.return_value = b'{"ok":true}'
    fake_resp.__enter__.return_value = fake_resp
    fake_resp.__exit__.return_value = False

    with mock.patch("collector.urllib.request.urlopen", return_value=fake_resp) as mock_open:
        res = collector.post_batch(
            "https://labwatch.example.com",
            {"hostname": "srv01", "ssh": []},
            api_key="lw_test_key",
        )
        assert res["ok"] is True
        ctx = mock_open.call_args.kwargs.get("context")
        assert isinstance(ctx, ssl.SSLContext)
        assert ctx.verify_mode == ssl.CERT_REQUIRED
        assert ctx.check_hostname is True
