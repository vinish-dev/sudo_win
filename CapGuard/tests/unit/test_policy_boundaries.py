"""Cross-phase authorization, attribution and audit invariants."""

import os
from pathlib import Path
from unittest.mock import Mock

import pytest

from capguard.policy import approve_rule, diff_policies, parse_lockfile
from capguard.store.jsonl_store import AuditEvent, JsonlEventEmitter
from capguard.watchdog import hook
from capguard.watchdog.attribution import Attribution

DEMO = Path(__file__).parents[1] / "fixtures/demo_app/capguard-lock.json"
PKG = "date-helper@1.0.0"


def test_versions_are_matched_by_identity() -> None:
    old = parse_lockfile(DEMO.read_text())
    new = old.model_copy(deep=True)
    new.packages[PKG].capabilities.fs_read.append("./.env")
    for packages in (new.packages, dict(reversed(new.packages.items()))):
        new.packages = packages
        report = diff_policies(old, new)
        assert report.has_blocking_jumps
        assert report.changes[0].previous_version == "1.0.0"
        assert not report.summary.upgraded_packages


def test_authorization(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lock = tmp_path / "lock.json"
    policy = parse_lockfile(DEMO.read_text())
    caps = policy.packages[PKG].capabilities
    caps.fs_read = ["./.env", "./.env.local"]
    caps.fs_write = ["./out"]
    caps.env_read.allow = ["SECRET_KEY"]
    caps.network.enabled = True
    caps.subprocess.enabled = True
    lock.write_text(policy.model_dump_json())
    monkeypatch.setattr(hook, "resolve_caller", lambda *_: Attribution("package", PKG, "x.py"))

    def check(action, target):
        hook._evaluate_and_enforce(
            policy=policy,
            mode="enforce",
            workspace_root=tmp_path,
            resolver=Mock(),
            emitter=Mock(),
            action=action,
            target=target,
            raw_frames=[],
        )

    requests = [
        ("fs_read", "./.env.local"),
        ("fs_write", "./out"),
        ("env_read", "SECRET_KEY"),
        ("network_connect", "example.org:443"),
        ("subprocess_exec", "whoami"),
    ]
    for action, target in [*requests, ("fs_read", "./.env")]:
        with pytest.raises(PermissionError):
            check(action, target)
    approve_rule(lock, PKG, "fs_read", "./.env", confirm_critical=True)
    policy = parse_lockfile(lock.read_text())
    check("fs_read", "./.env")
    for action, target in requests:
        with pytest.raises(PermissionError):
            check(action, target)


@pytest.mark.parametrize("failure", ["zero", "write", "sync"])
def test_log_failures_are_fatal(monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    event = AuditEvent.create(
        mode="enforce",
        layer="watchdog",
        package=PKG,
        action="fs_read",
        target="./.env",
        decision="block",
    )

    def write(fd, data):
        if failure == "write":
            raise OSError("failed write")
        return 0 if failure == "zero" else len(data)

    with monkeypatch.context() as scoped:
        scoped.setattr(os, "write", write)
        scoped.setattr(os, "fsync", Mock(side_effect=OSError("failed sync")))
        with pytest.raises(OSError):
            JsonlEventEmitter(123).emit(event)


def test_no_unscoped_grants() -> None:
    assert hook._match_network_rule("example.org:443", []) is None
    assert hook._match_subprocess_rule("whoami", []) is None


@pytest.mark.parametrize("mode", ["learn", "warn", "enforce"])
@pytest.mark.parametrize("missing", [False, True])
def test_audit_failure_aborts(mode, missing, tmp_path, monkeypatch, capsys):
    policy = parse_lockfile(DEMO.read_text())
    monkeypatch.setattr(hook, "resolve_caller", lambda *_: Attribution("package", PKG, "x.py"))
    emitter = Mock()
    emitter.emit.side_effect = OSError("simulated failure")
    with pytest.raises(SystemExit) as failure:
        hook._evaluate_and_enforce(
            policy=policy,
            mode=mode,
            workspace_root=tmp_path,
            resolver=Mock(),
            emitter=None if missing else emitter,
            action="env_read",
            target="SECRET_KEY",
            raw_frames=[],
        )
    assert failure.value.code == 1
    assert "audit persistence failed" in capsys.readouterr().err


def test_ambiguous_upgrade_does_not_inherit() -> None:
    old = parse_lockfile(DEMO.read_text())
    for entry in old.packages.values():
        entry.capabilities.network.enabled = True
    new = old.model_copy(deep=True)
    new.packages["date-helper@1.0.2"] = new.packages.pop(PKG)
    del new.packages["date-helper@1.0.1"]
    report = diff_policies(old, new)
    assert report.has_blocking_jumps
    assert report.added == ["date-helper@1.0.2"]
    assert report.removed == [PKG, "date-helper@1.0.1"]
    assert report.changes[0].previous_version is None


def test_missing_log_aborts_before_hook_install(monkeypatch, capsys):
    from capguard.watchdog import bootstrap

    monkeypatch.setenv("CAPGUARD_LOCKFILE", str(DEMO))
    monkeypatch.delenv("CAPGUARD_LOG_PATH", raising=False)
    monkeypatch.delenv("CAPGUARD_LOG_FD", raising=False)
    install = Mock()
    monkeypatch.setattr(bootstrap, "install_hooks", install)
    with pytest.raises(SystemExit) as exc:
        bootstrap.bootstrap_from_env()
    assert exc.value.code == 1
    install.assert_not_called()
    assert "audit log unavailable" in capsys.readouterr().err


def test_partial_writes_finish_before_sync(monkeypatch):
    event = AuditEvent.create(
        mode="enforce",
        layer="watchdog",
        package=PKG,
        action="fs_read",
        target="./.env",
        decision="block",
    )
    data = bytearray()

    def write(fd, chunk):
        data.extend(chunk[:7])
        return len(chunk[:7])

    synced = []
    with monkeypatch.context() as scoped:
        scoped.setattr(os, "write", write)
        scoped.setattr(os, "fsync", lambda fd: synced.append(bytes(data)))
        JsonlEventEmitter(123).emit(event)
    assert synced == [event.to_json_line().encode()]
