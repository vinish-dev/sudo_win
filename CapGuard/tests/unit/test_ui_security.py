"""Unit & security tests for the hardened 127.0.0.1 CapGuard UI control plane."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from capguard.cli import app as cli_app
from capguard.policy import parse_lockfile
from capguard.store.jsonl_store import AuditEvent
from capguard.ui.server import create_app, run_server

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
DEMO_APP = FIXTURES / "demo_app"


@pytest.fixture
def ui_env(tmp_path: Path) -> tuple[TestClient, Path, Path, str]:
    ws = tmp_path / "app"
    ws.mkdir()
    lock_path = ws / "capguard-lock.json"
    shutil.copy2(DEMO_APP / "capguard-lock.json", lock_path)

    log_dir = ws / ".capguard"
    log_dir.mkdir()
    log_path = log_dir / "events.jsonl"
    ev = AuditEvent.create(
        mode="enforce",
        layer="watchdog",
        package="date-helper@1.0.1",
        action="fs_read",
        target="./.env",
        decision="block",
    )
    log_path.write_text(ev.to_json_line(), encoding="utf-8")

    token = "a" * 64
    fastapi_app = create_app(
        workspace_root=ws,
        lock_path=lock_path,
        log_path=log_path,
        port=7700,
        session_token=token,
    )
    client = TestClient(fastapi_app, base_url="http://127.0.0.1:7700")
    return client, lock_path, log_path, token


def test_ui_01_and_02_missing_or_wrong_token_returns_401(
    ui_env: tuple[TestClient, Path, Path, str],
) -> None:
    client, lock_path, _log_path, _token = ui_env
    before = lock_path.read_bytes()
    body = {
        "package_id": "date-helper@1.0.0",
        "action": "fs_read",
        "target": "./data/info.txt",
        "reason": "Needed for test",
        "confirm_critical": True,
    }

    no_tok = client.post("/api/approve", json=body)
    assert no_tok.status_code == 401
    assert no_tok.json()["error_code"] == "INVALID_SESSION_TOKEN"

    bad_tok = client.post("/api/approve", json=body, headers={"X-CapGuard-Token": "deadbeef"})
    assert bad_tok.status_code == 401
    assert lock_path.read_bytes() == before


def test_ui_03_cross_origin_csrf_returns_403(
    ui_env: tuple[TestClient, Path, Path, str],
) -> None:
    client, _lock, _log, token = ui_env
    res = client.post(
        "/api/approve",
        json={
            "package_id": "date-helper@1.0.0",
            "action": "fs_read",
            "target": "./data/info.txt",
            "reason": "CSRF test",
        },
        headers={
            "X-CapGuard-Token": token,
            "Origin": "https://evil.example",
        },
    )
    assert res.status_code == 403
    assert res.json()["error_code"] == "FORBIDDEN_ORIGIN_OR_HOST"


def test_ui_04_dns_rebinding_bad_host_returns_403(
    ui_env: tuple[TestClient, Path, Path, str],
) -> None:
    client, _lock, _log, _token = ui_env
    res = client.get("/api/packages", headers={"Host": "attacker.com:7700"})
    assert res.status_code == 403
    assert res.json()["error_code"] == "FORBIDDEN_ORIGIN_OR_HOST"


@pytest.mark.parametrize("bad_target", ["*", "/", "**", "0.0.0.0", "all"])
def test_ui_05_wildcard_grant_rejected_with_403(
    ui_env: tuple[TestClient, Path, Path, str],
    bad_target: str,
) -> None:
    client, lock_path, _log, token = ui_env
    before = lock_path.read_bytes()
    res = client.post(
        "/api/approve",
        json={
            "package_id": "date-helper@1.0.0",
            "action": "fs_read",
            "target": bad_target,
            "reason": "Attempt wildcard",
            "confirm_critical": True,
        },
        headers={
            "X-CapGuard-Token": token,
            "Origin": "http://127.0.0.1:7700",
        },
    )
    assert res.status_code == 403
    assert res.json()["error_code"] == "WILDCARD_GRANT_FORBIDDEN"
    assert lock_path.read_bytes() == before


def test_ui_critical_requires_confirm_and_succeeds_when_confirmed(
    ui_env: tuple[TestClient, Path, Path, str],
) -> None:
    client, lock_path, _log, token = ui_env
    headers = {"X-CapGuard-Token": token, "Origin": "http://127.0.0.1:7700"}

    unconfirmed = client.post(
        "/api/approve",
        json={
            "package_id": "date-helper@1.0.0",
            "action": "fs_read",
            "target": "./.env",
            "reason": "Config read",
            "confirm_critical": False,
        },
        headers=headers,
    )
    assert unconfirmed.status_code == 400
    assert unconfirmed.json()["error_code"] == "ERR_CRITICAL_CONFIRM_REQUIRED"

    confirmed = client.post(
        "/api/approve",
        json={
            "package_id": "date-helper@1.0.0",
            "action": "fs_read",
            "target": "./.env",
            "reason": "Config read",
            "confirm_critical": True,
        },
        headers=headers,
    )
    assert confirmed.status_code == 200
    updated = parse_lockfile(lock_path.read_text(encoding="utf-8"))
    assert "./.env" in updated.packages["date-helper@1.0.0"].capabilities.fs_read


def test_ui_06_non_loopback_bind_is_forbidden() -> None:
    with pytest.raises(ValueError, match="non-loopback"):
        run_server(host="0.0.0.0", port=7700)

    res = CliRunner().invoke(cli_app, ["ui", "--host", "0.0.0.0"])
    assert res.exit_code == 1


def test_ui_endpoints_and_sse_streaming(
    ui_env: tuple[TestClient, Path, Path, str],
) -> None:
    client, _lock, _log, _token = ui_env

    root = client.get("/")
    assert root.status_code == 200
    assert "CapGuard" in root.text

    status = client.get("/api/status")
    assert status.status_code == 200
    assert status.json()["event_count"] == 1

    pkgs = client.get("/api/packages")
    assert pkgs.status_code == 200
    assert len(pkgs.json()["packages"]) >= 2

    alerts = client.get("/api/alerts")
    assert alerts.status_code == 200
    assert alerts.json()["events"][0]["package"] == "date-helper@1.0.1"

    sse = client.get("/api/alerts?once=true", headers={"Accept": "text/event-stream"})
    assert sse.status_code == 200
    assert "event: alert" in sse.text
    data_line = next(line for line in sse.text.splitlines() if line.startswith("data: "))
    parsed = json.loads(data_line[len("data: ") :])
    assert parsed["target"] == "./.env"
