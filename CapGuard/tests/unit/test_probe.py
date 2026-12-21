"""Unit tests for host OS, LSM, and Landlock ABI probing and capguard doctor."""

from __future__ import annotations

import errno
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from capguard.cli import app
from capguard.sandbox import probe


def test_read_active_lsm_parses_and_handles_missing(tmp_path: Path) -> None:
    lsm_file = tmp_path / "lsm"
    lsm_file.write_text("lockdown,capability,landlock,yama,apparmor\n", encoding="utf-8")
    assert read_lsm_result(lsm_file) == [
        "lockdown",
        "capability",
        "landlock",
        "yama",
        "apparmor",
    ]
    assert probe.read_active_lsm(tmp_path / "does_not_exist") == []


def read_lsm_result(path: Path) -> list[str]:
    return probe.read_active_lsm(path)


def test_probe_host_does_not_crash_on_current_os() -> None:
    info = probe.probe_host()
    assert info.os_name
    assert info.arch
    assert info.python_version
    if not sys.platform.startswith("linux"):
        assert info.landlock_available is False
        assert info.landlock_abi is None
        assert info.lsm_list == []


def test_probe_landlock_abi_mocked_linux(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe.sys, "platform", "linux")

    fake_libc_ok = SimpleNamespace(syscall=lambda _nr, _attr, _sz, _flags: 5)
    monkeypatch.setattr(probe.ctypes, "CDLL", lambda *_args, **_kwargs: fake_libc_ok)
    abi, reason = probe.probe_landlock_abi()
    assert abi == 5
    assert reason == "ABI v5"

    def _enosys(_nr: int, _attr: object, _sz: int, _flags: int) -> int:
        probe.ctypes.set_errno(errno.ENOSYS)
        return -1

    fake_libc_nosys = SimpleNamespace(syscall=_enosys)
    monkeypatch.setattr(probe.ctypes, "CDLL", lambda *_args, **_kwargs: fake_libc_nosys)
    abi2, reason2 = probe.probe_landlock_abi()
    assert abi2 is None
    assert "unavailable" in reason2


def test_capguard_doctor_cli_runs_cleanly() -> None:
    runner = CliRunner()
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0
    assert "OS:" in result.stdout
    assert "Architecture:" in result.stdout
    assert "Python:" in result.stdout
    assert "LSMs:" in result.stdout
    assert "Landlock:" in result.stdout
