"""Phase 4 Landlock kernel ceiling unit & adversarial bypass tests (ATK-05, NEG-03, NEG-09)."""

from __future__ import annotations

import ctypes
import errno
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from capguard.policy.models import parse_lockfile
from capguard.sandbox.landlock_linux import (
    LANDLOCK_ACCESS_FS_IOCTL_DEV,
    LANDLOCK_ACCESS_FS_REFER,
    LANDLOCK_ACCESS_FS_TRUNCATE,
    LandlockError,
    LandlockNetPortAttr,
    LandlockPathBeneathAttr,
    handled_fs_mask_for_abi,
)
from capguard.sandbox.ruleset_builder import (
    LandlockSpec,
    apply_sandbox,
    build_process_ceiling,
)

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
DEMO_APP = FIXTURES / "demo_app"


def test_landlock_struct_sizes_and_abi_masks() -> None:
    assert ctypes.sizeof(LandlockPathBeneathAttr) == 12
    assert ctypes.sizeof(LandlockNetPortAttr) == 16

    v1 = handled_fs_mask_for_abi(1)
    assert not (v1 & LANDLOCK_ACCESS_FS_REFER)
    assert not (v1 & LANDLOCK_ACCESS_FS_TRUNCATE)
    assert not (v1 & LANDLOCK_ACCESS_FS_IOCTL_DEV)

    v2 = handled_fs_mask_for_abi(2)
    assert v2 & LANDLOCK_ACCESS_FS_REFER
    assert not (v2 & LANDLOCK_ACCESS_FS_TRUNCATE)

    v3 = handled_fs_mask_for_abi(3)
    assert v3 & LANDLOCK_ACCESS_FS_TRUNCATE
    assert not (v3 & LANDLOCK_ACCESS_FS_IOCTL_DEV)

    v5 = handled_fs_mask_for_abi(5)
    assert v5 & LANDLOCK_ACCESS_FS_IOCTL_DEV


def test_build_process_ceiling_protects_lockfile_and_logs(tmp_path: Path) -> None:
    ws = tmp_path / "app"
    ws.mkdir()
    (ws / ".capguard").mkdir()
    events = ws / ".capguard" / "events.jsonl"
    events.write_text("", encoding="utf-8")
    lock_file = ws / "capguard-lock.json"

    payload = json.loads((DEMO_APP / "capguard-lock.json").read_text(encoding="utf-8"))
    payload["packages"]["python-dotenv@1.2.4"]["capabilities"]["fs_write"] = [
        "./capguard-lock.json",
        "./.capguard/events.jsonl",
    ]
    lock_file.write_text(json.dumps(payload), encoding="utf-8")
    policy = parse_lockfile(payload)

    spec = build_process_ceiling(policy, ws)
    assert lock_file.resolve() not in spec.write_paths
    assert events.resolve() not in spec.write_paths


def test_neg_03_strict_os_unavailable_raises_landlock_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "capguard.sandbox.ruleset_builder.probe_landlock_abi",
        lambda: (None, "unavailable in test"),
    )
    spec = LandlockSpec(read_paths=[], write_paths=[], tcp_connect_ports=[], tcp_bind_ports=[])
    with pytest.raises(LandlockError, match="--strict-os"):
        apply_sandbox(spec, strict_os=True)


def _run_capguard_linux(
    args: list[str],
    *,
    cwd: Path,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "capguard.cli", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=30,
    )


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux Landlock kernel required")
def test_atk_05_ctypes_libc_open_and_connect_blocked_by_landlock(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    canary = tmp_path / "outside_secret" / "id_rsa"
    canary.parent.mkdir(parents=True)
    canary.write_text("ssh-secret-canary", encoding="utf-8")

    lock_path = ws / "capguard-lock.json"
    lock_data = json.loads((DEMO_APP / "capguard-lock.json").read_text(encoding="utf-8"))
    lock_path.write_text(json.dumps(lock_data), encoding="utf-8")
    log_path = ws / ".capguard" / "events.jsonl"

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        # 1. Control run (unconfined): raw ctypes libc.open() succeeds
        ctrl_script = (
            "import ctypes, os; "
            "libc = ctypes.CDLL('libc.so.6', use_errno=True); "
            f"fd = libc.open({str(canary).encode()!r}, 0); "
            "assert fd >= 0, f'expected fd >= 0, got {fd} errno={ctypes.get_errno()}'; "
            "os.close(fd); "
            "print('CTRL_OPEN_OK')"
        )
        ctrl = subprocess.run(
            [sys.executable, "-c", ctrl_script],
            cwd=str(ws),
            capture_output=True,
            text=True,
            check=True,
        )
        assert "CTRL_OPEN_OK" in ctrl.stdout

        # 2. Protected run (--enforce --strict-os): ctypes libc.open() bypasses Python hook
        #    but is hard-denied by Linux Landlock with EACCES!
        prot_script = (
            "import ctypes, errno, socket\n"
            "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n"
            "ctypes.set_errno(0)\n"
            f"fd = libc.open({str(canary).encode()!r}, 0)\n"
            "err = ctypes.get_errno()\n"
            "assert fd == -1 and err == errno.EACCES, f'expected EACCES, got fd={fd} err={err}'\n"
            "s = socket.socket()\n"
            "s.settimeout(2)\n"
            "try:\n"
            f"    s.connect(('127.0.0.1', {port}))\n"
            "    raise AssertionError('connect should have been blocked')\n"
            "except PermissionError:\n"
            "    pass\n"
            "print('LANDLOCK_EACCES_OK')\n"
        )
        (ws / "probe_bypass.py").write_text(prot_script, encoding="utf-8")

        prot = _run_capguard_linux(
            [
                "run",
                "--enforce",
                "--strict-os",
                "--lock",
                str(lock_path),
                "--log",
                str(log_path),
                "--path",
                str(ws),
                "--",
                "python",
                "-m",
                "probe_bypass",
            ],
            cwd=ws,
        )
        assert prot.returncode == 0, prot.stderr
        assert "LANDLOCK_EACCES_OK" in prot.stdout
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux Landlock kernel required")
def test_neg_02_nonexistent_path_aborts_with_landlock_error(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist_12345"
    spec = LandlockSpec(
        read_paths=[missing],
        write_paths=[],
        tcp_connect_ports=[],
        tcp_bind_ports=[],
    )
    with pytest.raises(LandlockError) as exc_info:
        apply_sandbox(spec, strict_os=True, enforce_existing_paths=True)
    assert exc_info.value.errno_val == errno.ENOENT


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux Landlock kernel required")
def test_neg_09_child_cannot_overwrite_lockfile_or_truncate_logs(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    lock_path = ws / "capguard-lock.json"
    lock_data = json.loads((DEMO_APP / "capguard-lock.json").read_text(encoding="utf-8"))
    lock_path.write_text(json.dumps(lock_data), encoding="utf-8")
    before_lock = lock_path.read_bytes()

    log_dir = ws / ".capguard"
    log_dir.mkdir()
    log_path = log_dir / "events.jsonl"
    log_path.write_text('{"seed":true}\n', encoding="utf-8")

    tamper_script = (
        "import ctypes, errno, os; "
        "libc = ctypes.CDLL('libc.so.6', use_errno=True); "
        "ctypes.set_errno(0); "
        f"fd1 = libc.open({str(lock_path).encode()!r}, os.O_WRONLY); "
        "err1 = ctypes.get_errno(); "
        "assert fd1 == -1 and err1 == errno.EACCES, f'lockfile write not blocked: {fd1} {err1}'; "
        "ctypes.set_errno(0); "
        f"fd2 = libc.open({str(log_path).encode()!r}, os.O_WRONLY | os.O_TRUNC); "
        "err2 = ctypes.get_errno(); "
        "assert fd2 == -1 and err2 == errno.EACCES, f'log truncate not blocked: {fd2} {err2}'; "
        "print('TAMPER_BLOCKED_OK')"
    )
    (ws / "tamper.py").write_text(tamper_script, encoding="utf-8")

    res = _run_capguard_linux(
        [
            "run",
            "--enforce",
            "--strict-os",
            "--lock",
            str(lock_path),
            "--log",
            str(log_path),
            "--path",
            str(ws),
            "--",
            "python",
            "-m",
            "tamper",
        ],
        cwd=ws,
    )
    assert res.returncode == 0, res.stderr
    assert "TAMPER_BLOCKED_OK" in res.stdout
    assert lock_path.read_bytes() == before_lock
    assert log_path.read_text(encoding="utf-8").startswith('{"seed":true}\n')
