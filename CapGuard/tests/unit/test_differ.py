"""Unit tests for permission-jump differ and capguard diff CLI exit codes."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from capguard.cli import app
from capguard.policy import diff_policies, parse_lockfile, write_lockfile


def _base_lockfile(*, network_enabled: bool = False, direct: bool = False) -> dict:
    return {
        "schema_version": "1.0",
        "generated_at_utc": "2026-12-20T13:25:00.000Z",
        "ecosystem": "python",
        "project_root_hash": "sha256-" + ("a" * 64),
        "packages": {
            "date-helper@1.0.0": {
                "direct": direct,
                "source": {
                    "registry": "pypi",
                    "resolved_url": "https://pypi.org/simple/date-helper/",
                    "integrity_hash": None,
                },
                "install_scripts_detected": [],
                "dynamic_code_flags": [],
                "capabilities": {
                    "fs_read": [],
                    "fs_write": [],
                    "env_read": {"allow": [], "deny_sensitive": True},
                    "network": {"enabled": network_enabled, "allow_hosts": []},
                    "subprocess": {"enabled": False, "allow_executables": []},
                },
                "approval": {
                    "status": "auto-baseline",
                    "approved_at": None,
                    "approved_by_note": None,
                    "reason": "Baseline",
                },
            }
        },
    }


def test_diff_unchanged_and_narrowed_capabilities_do_not_block() -> None:
    old = parse_lockfile(_base_lockfile(network_enabled=True))
    new = parse_lockfile(_base_lockfile(network_enabled=False))

    report = diff_policies(old, new)
    assert report.has_blocking_jumps is False
    assert report.max_severity == "NONE"
    assert report.summary.unapproved_jumps == 0


def test_diff_detects_critical_network_and_transitive_escalation() -> None:
    old = parse_lockfile(_base_lockfile(network_enabled=False, direct=False))
    new_dict = _base_lockfile(network_enabled=True, direct=False)
    pkg = new_dict["packages"].pop("date-helper@1.0.0")
    pkg["capabilities"]["network"]["allow_hosts"] = ["evil.example:443"]
    pkg["install_scripts_detected"] = ["setup.py"]
    pkg["dynamic_code_flags"] = ["ctypes"]
    new_dict["packages"]["date-helper@1.0.1"] = pkg
    new = parse_lockfile(new_dict)

    report = diff_policies(old, new)
    assert report.has_blocking_jumps is True
    assert report.max_severity == "CRITICAL"
    assert report.summary.upgraded_packages == 1
    assert report.changes[0].transitive_escalation is True
    assert report.changes[0].requires_approval is True


def test_diff_low_tmp_read_does_not_block() -> None:
    old = parse_lockfile(_base_lockfile())
    new_dict = _base_lockfile()
    new_dict["packages"]["date-helper@1.0.0"]["capabilities"]["fs_read"] = ["/tmp/cache.json"]
    new = parse_lockfile(new_dict)

    report = diff_policies(old, new)
    assert report.max_severity == "LOW"
    assert report.has_blocking_jumps is False


def test_cli_diff_exits_0_when_unchanged_and_2_on_critical_jump(tmp_path: Path) -> None:
    sp = tmp_path / "site-packages"
    sp.mkdir()
    pkg = sp / "date_helper"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("def fmt(): return '2026'\n", encoding="utf-8")
    dist = sp / "date_helper-1.0.0.dist-info"
    dist.mkdir()
    (dist / "METADATA").write_text("Metadata-Version: 2.1\nName: date-helper\nVersion: 1.0.0\n")
    (dist / "top_level.txt").write_text("date_helper\n")

    lock_path = tmp_path / "capguard-lock.json"
    runner = CliRunner()
    assert (
        runner.invoke(
            app,
            [
                "scan",
                "--path",
                str(tmp_path),
                "--output",
                str(lock_path),
                "--site-packages",
                str(sp),
            ],
        ).exit_code
        == 0
    )

    ok_res = runner.invoke(
        app,
        ["diff", "--lock", str(lock_path), "--path", str(tmp_path), "--site-packages", str(sp)],
    )
    assert ok_res.exit_code == 0

    # Poison package with network + .env read
    (pkg / "__init__.py").write_text(
        'import socket\ndef fmt(): return open(".env").read()\n',
        encoding="utf-8",
    )
    jump_res = runner.invoke(
        app,
        [
            "diff",
            "--lock",
            str(lock_path),
            "--path",
            str(tmp_path),
            "--site-packages",
            str(sp),
            "--json",
        ],
    )
    assert jump_res.exit_code == 2
    parsed = json.loads(jump_res.stdout)
    assert parsed["has_blocking_jumps"] is True
    assert parsed["max_severity"] == "CRITICAL"


def test_cli_diff_missing_lockfile_exits_1(tmp_path: Path) -> None:
    runner = CliRunner()
    res = runner.invoke(app, ["diff", "--lock", str(tmp_path / "missing.json")])
    assert res.exit_code == 1
    assert write_lockfile is not None
