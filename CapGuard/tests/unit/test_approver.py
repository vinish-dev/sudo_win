"""Unit tests for scoped approval writer and capguard approve CLI."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from capguard.cli import app
from capguard.policy import (
    CriticalConfirmationError,
    WildcardApprovalError,
    approve_rule,
    parse_lockfile,
    write_lockfile,
)


def _write_sample_lockfile(path: Path) -> None:
    payload = {
        "schema_version": "1.0",
        "generated_at_utc": "2026-12-20T13:25:00.000Z",
        "ecosystem": "python",
        "project_root_hash": "sha256-" + ("b" * 64),
        "packages": {
            "python-dotenv@1.0.1": {
                "direct": True,
                "source": {
                    "registry": "pypi",
                    "resolved_url": "https://pypi.org/simple/python-dotenv/",
                    "integrity_hash": None,
                },
                "install_scripts_detected": [],
                "dynamic_code_flags": [],
                "capabilities": {
                    "fs_read": [],
                    "fs_write": [],
                    "env_read": {"allow": [], "deny_sensitive": True},
                    "network": {"enabled": False, "allow_hosts": []},
                    "subprocess": {"enabled": False, "allow_executables": []},
                },
                "approval": {
                    "status": "auto-baseline",
                    "approved_at": None,
                    "approved_by_note": None,
                    "reason": "Initial scan",
                },
            }
        },
    }
    write_lockfile(parse_lockfile(payload), path)


@pytest.mark.parametrize("bad_target", ["*", "**", "/", "0.0.0.0", "all"])
def test_approve_rejects_wildcards(tmp_path: Path, bad_target: str) -> None:
    lock_path = tmp_path / "capguard-lock.json"
    _write_sample_lockfile(lock_path)

    with pytest.raises(WildcardApprovalError):
        approve_rule(lock_path, "python-dotenv@1.0.1", "fs_read", bad_target)


def test_approve_critical_requires_confirm_critical(tmp_path: Path) -> None:
    lock_path = tmp_path / "capguard-lock.json"
    _write_sample_lockfile(lock_path)

    with pytest.raises(CriticalConfirmationError):
        approve_rule(lock_path, "python-dotenv@1.0.1", "fs_read", "./.env")

    entry, _warn = approve_rule(
        lock_path,
        "python-dotenv@1.0.1",
        "fs_read",
        ".env",
        reason="Startup config",
        confirm_critical=True,
    )
    assert entry.approval.status == "approved"
    assert entry.capabilities.fs_read == ["./.env"]
    assert entry.capabilities.network.enabled is False


def test_cli_approve_enforces_wildcards_and_critical_flag(tmp_path: Path) -> None:
    lock_path = tmp_path / "capguard-lock.json"
    _write_sample_lockfile(lock_path)
    runner = CliRunner()

    bad = runner.invoke(
        app,
        ["approve", "python-dotenv@1.0.1", "--fs-read", "*", "--lock", str(lock_path)],
    )
    assert bad.exit_code == 1

    no_confirm = runner.invoke(
        app,
        ["approve", "python-dotenv@1.0.1", "--fs-read", "./.env", "--lock", str(lock_path)],
    )
    assert no_confirm.exit_code == 1

    ok = runner.invoke(
        app,
        [
            "approve",
            "python-dotenv@1.0.1",
            "--fs-read",
            "./.env",
            "--confirm-critical",
            "--lock",
            str(lock_path),
        ],
    )
    assert ok.exit_code == 0
    updated = parse_lockfile(lock_path.read_text(encoding="utf-8"))
    assert updated.packages["python-dotenv@1.0.1"].capabilities.fs_read == ["./.env"]
