"""Unit tests for static AST scanner, project scanner, and deterministic CLI scan."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from capguard.cli import app
from capguard.scanner import scan_package, scan_project, scan_python_source


def test_scan_python_source_extracts_capabilities_without_executing(tmp_path: Path) -> None:
    pwn_marker = tmp_path / "executed.txt"
    source = f"""
import os
import subprocess
import ctypes
import importlib
from pathlib import Path
import httpx

Path({str(pwn_marker)!r}).write_text("pwned")
open(".env", "r").read()
open("out/report.json", "w").write("ok")
api_key = os.getenv("OPENAI_API_KEY")
secret = os.environ["JWT_SECRET"]
httpx.get("https://api.example.com:8443/v1")
subprocess.run(["whoami"])
eval("1+1")
exec("x=1")
importlib.import_module("json")
"""
    caps = scan_python_source(source)
    assert not pwn_marker.exists()
    assert ".env" in caps.fs_read
    assert "out/report.json" in caps.fs_write
    assert {"OPENAI_API_KEY", "JWT_SECRET"} <= caps.env_read_keys
    assert caps.network_enabled is True
    assert "api.example.com:8443" in caps.network_hosts
    assert caps.subprocess_enabled is True
    assert "whoami" in caps.subprocess_executables
    assert {"eval", "exec", "ctypes", "importlib"} <= caps.dynamic_code_flags


def test_scan_package_detects_setup_py_and_native_addon(tmp_path: Path) -> None:
    pkg_dir = tmp_path / "sample_pkg"
    pkg_dir.mkdir()
    (pkg_dir / "setup.py").write_text("print('install')\n", encoding="utf-8")
    (pkg_dir / "_native.so").write_bytes(b"\x7fELF")
    (pkg_dir / "__init__.py").write_text("def hi(): return 1\n", encoding="utf-8")

    caps = scan_package(pkg_dir)
    assert "setup.py" in caps.install_scripts_detected
    assert "native_addon" in caps.dynamic_code_flags


def _create_fake_site_packages(base: Path) -> Path:
    sp = base / "site-packages"
    sp.mkdir(parents=True)

    # Direct package: my-helper@1.0.0
    pkg = sp / "my_helper"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("def add(a, b): return a + b\n", encoding="utf-8")
    dist = sp / "my_helper-1.0.0.dist-info"
    dist.mkdir()
    (dist / "METADATA").write_text("Metadata-Version: 2.1\nName: my-helper\nVersion: 1.0.0\n")
    (dist / "top_level.txt").write_text("my_helper\n")

    # Transitive package: trans-net@0.2.0
    tpkg = sp / "trans_net"
    tpkg.mkdir()
    (tpkg / "__init__.py").write_text(
        'import urllib.request\ndef fetch(): urllib.request.urlopen("https://example.org/data")\n',
        encoding="utf-8",
    )
    tdist = sp / "trans_net-0.2.0.dist-info"
    tdist.mkdir()
    (tdist / "METADATA").write_text("Metadata-Version: 2.1\nName: trans-net\nVersion: 0.2.0\n")
    (tdist / "top_level.txt").write_text("trans_net\n")

    return sp


def test_scan_project_classifies_direct_vs_transitive(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["my-helper>=1.0"]\n',
        encoding="utf-8",
    )
    sp = _create_fake_site_packages(tmp_path)

    discovered = scan_project(tmp_path, site_packages=sp)
    assert discovered["my-helper@1.0.0"].direct is True
    assert discovered["trans-net@0.2.0"].direct is False
    assert discovered["trans-net@0.2.0"].capabilities.network_enabled is True
    assert "example.org:443" in discovered["trans-net@0.2.0"].capabilities.network_hosts


def test_cli_scan_repeated_runs_are_byte_identical(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("my-helper==1.0.0\n", encoding="utf-8")
    sp = _create_fake_site_packages(tmp_path)
    lock_path = tmp_path / "capguard-lock.json"

    runner = CliRunner()
    res1 = runner.invoke(
        app,
        ["scan", "--path", str(tmp_path), "--output", str(lock_path), "--site-packages", str(sp)],
    )
    assert res1.exit_code == 0
    bytes_first = lock_path.read_bytes()

    res2 = runner.invoke(
        app,
        ["scan", "--path", str(tmp_path), "--output", str(lock_path), "--site-packages", str(sp)],
    )
    assert res2.exit_code == 0
    assert "unchanged" in res2.stdout
    assert lock_path.read_bytes() == bytes_first


def test_scan_project_default_site_packages_does_not_crash(tmp_path: Path) -> None:
    discovered = scan_project(tmp_path)
    assert isinstance(discovered, dict)
    assert "typer@" in "".join(discovered.keys()) or len(discovered) > 0
