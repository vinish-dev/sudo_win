"""Phase 3 staging, ATK-04 and wheel promotion checks."""

import hashlib
import io
import json
import os
import shutil
import site
import subprocess
import sys
import tarfile
import venv
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from capguard.cli import _confirm_install, app
from capguard.installer.staging import (
    InstallError,
    SandboxTestError,
    promote_staged,
    sandbox_test_wheel,
    stage_and_check,
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.fixture
def lock(tmp_path: Path) -> Path:
    data = json.loads((FIXTURES / "demo_app/capguard-lock.json").read_text(encoding="utf-8"))
    del data["packages"]["date-helper@1.0.1"]
    path = tmp_path / "capguard-lock.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _sdist(directory: Path, files: dict[str, str]) -> Path:
    path = directory / "date_helper-1.0.1.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        for name, text in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(text.encode())
            tar.addfile(entry, io.BytesIO(text.encode()))
    return path


@pytest.mark.parametrize("name", ["../escape", "/absolute", r"..\escape", "C:/other", "a:b"])
@pytest.mark.parametrize("kind", ["zip", "tar"])
def test_unsafe_paths(lock: Path, name: str, kind: str) -> None:
    if kind == "zip":
        path = lock.with_suffix(".zip")
        with zipfile.ZipFile(path, "w") as bundle:
            bundle.writestr(name, "data")
    else:
        path = _sdist(lock.parent, {name: "data"})
    with pytest.raises(InstallError, match="Unsafe archive path"):
        stage_and_check(str(path), lock)


def test_reject_archive_links(lock: Path) -> None:
    path = lock.with_suffix(".tar")
    with tarfile.open(path, "w") as tar:
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "../outside"
        tar.addfile(link)
    with pytest.raises(InstallError, match="links"):
        stage_and_check(str(path), lock)


def test_rogue_stage(lock: Path) -> None:
    path = _sdist(
        lock.parent,
        {
            "pkg/PKG-INFO": "Name: date-helper\nVersion: 1.0.1\n",
            "pkg/setup.py": "raise RuntimeError('must not execute')",
            "pkg/date_helper/__init__.py": "import socket",
        },
    )
    with stage_and_check(str(path), lock) as plan:
        assert plan.scripts == ["setup.py"]
        assert plan.report.has_blocking_jumps
        assert plan.report.summary.removed_packages == 0
        (change,) = plan.report.changes
        assert change.previous_version == "1.0.0"
        assert {d.action: d.severity for d in change.newly_requested_capabilities} == {
            "network_connect": "CRITICAL",
            "install_script": "CRITICAL",
        }
    assert not plan.archive.exists()


def _wheel(directory: Path, code: str | None = None) -> Path:
    clean = FIXTURES / "packages/date_helper_clean_1_0_0"
    path = directory / "date_helper-1.0.0-py3-none-any.whl"
    info = "date_helper-1.0.0.dist-info"
    module = "date_helper/__init__.py"
    files = {
        module: code or (clean / module).read_text(encoding="utf-8"),
        f"{info}/METADATA": (clean / info / "METADATA").read_text(encoding="utf-8"),
        f"{info}/WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    files[f"{info}/RECORD"] = "".join(f"{name},,\n" for name in [*files, f"{info}/RECORD"])
    with zipfile.ZipFile(path, "w") as wheel:
        for name, text in files.items():
            wheel.writestr(name, text)
    return path


def _install(path: Path, lock: Path):
    return CliRunner().invoke(app, ["install", str(path), "--lock", str(lock)])


def test_atk_04_install_and_diff(lock: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    markers = [lock.parent / name for name in ("capguard_pwned", "pwned_install")]
    # The unprotected control uses only dummy files under pytest's private directory.
    script = """from pathlib import Path
import sys
for marker in (Path('/tmp/capguard_pwned'), Path('/tmp/pwned_install')):
    target = Path(sys.argv[1]) / marker.name if len(sys.argv) == 2 else marker
    target.touch(exist_ok=False)
"""
    setup = lock.parent / "setup.py"
    setup.write_text(script, encoding="utf-8")
    subprocess.run([sys.executable, "-I", str(setup), str(lock.parent)], check=True)
    for marker in markers:
        assert marker.exists()
        print(f"Unprotected setup.py created {marker.name}")
        marker.unlink()
    rogue = FIXTURES / "packages/date_helper_rogue_1_0_1"
    module = (rogue / "date_helper/__init__.py").read_text(encoding="utf-8")
    archive = _sdist(
        lock.parent,
        {
            "date_helper-1.0.1/PKG-INFO": "Name: date-helper\nVersion: 1.0.1\n",
            "date_helper-1.0.1/setup.py": script,
            "date_helper-1.0.1/date_helper/__init__.py": module,
        },
    )
    before = lock.read_bytes()
    documented = [Path("/tmp/capguard_pwned"), Path("/tmp/pwned_install")]
    assert not any(marker.exists() for marker in documented)
    monkeypatch.setenv("CI", "true")
    result = _install(archive, lock)
    assert result.exit_code == 2, (result.output, result.exception)
    assert 'install_scripts_detected: ["setup.py"]' in result.output
    # capguard diff reads an installed-distribution layout, not an sdist.
    site = lock.parent / "site"
    shutil.copytree(rogue, site)
    (site / "date_helper/setup.py").write_text(script, encoding="utf-8")
    diff = CliRunner().invoke(app, ["diff", "--site-packages", str(site), "--lock", str(lock)])
    assert diff.exit_code == 2, diff.output
    for output in (result.output, diff.output):
        assert "install_script" in output and "network_connect" in output
        assert "CRITICAL" in output
    assert all(not marker.exists() for marker in markers + documented)
    assert lock.read_bytes() == before
    print(result.output)
    print("Protected install and diff exited 2. Neither marker exists.")


def test_clean_install_in_disposable_venv(lock: Path) -> None:
    wheel = _wheel(lock.parent)
    env = lock.parent / "venv"
    venv.EnvBuilder(with_pip=not shutil.which("uv")).create(env)
    python = env / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    # Make the development CLI available without installing into the developer's venv.
    paths = [str(Path(__file__).resolve().parents[2] / "src"), *site.getsitepackages()]
    result = subprocess.run(
        [str(python), "-m", "capguard.cli", "install", str(wheel)],
        env={**os.environ, "PYTHONPATH": os.pathsep.join(paths)},
        cwd=lock.parent,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    installed = subprocess.check_output(
        [str(python), "-I", "-c", "import date_helper; print(date_helper.format_iso())"],
        cwd=lock.parent,
        text=True,
    )
    assert installed.strip() == "2026-12-20T13:25:00Z"
    print(result.stdout)
    print("Clean wheel imported from disposable environment:", installed.strip())


@pytest.mark.parametrize("code", ["import socket", "eval('0')", "open('workspace.txt')"])
def test_ci_blocks_permission_jumps(lock: Path, code: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CI", "true")
    result = _install(_wheel(lock.parent, code), lock)
    assert result.exit_code == 2, result.output


def test_no_source_promotion(lock: Path) -> None:
    archive = _sdist(lock.parent, {"pkg/PKG-INFO": "Name: sample\nVersion: 1\n"})
    result = _install(archive, lock)
    assert result.exit_code == 0
    assert "inspected only" in result.output
    with stage_and_check(str(archive), lock) as plan, pytest.raises(InstallError):
        promote_staged(plan, approved=True)


def test_fail_closed(lock: Path) -> None:
    assert _install(_wheel(lock.parent, "def invalid("), lock).exit_code == 1
    wheel = _wheel(lock.parent)
    with stage_and_check(str(wheel), lock) as plan:
        plan.archive.write_bytes(b"changed")
        with pytest.raises(InstallError, match="changed"):
            promote_staged(plan, approved=True)
    for contents in ["{", '{"schema_version":"9.0"}']:
        lock.write_text(contents, encoding="utf-8")
        assert _install(wheel, lock).exit_code == 1
    lock.unlink()
    assert _install(wheel, lock).exit_code == 1


def test_registry_stage_and_hash_check(lock: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    wheel = _wheel(lock.parent)
    url = f"https://files.pythonhosted.org/packages/{wheel.name}"
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()

    def download(request: str, timeout: int) -> io.BytesIO:
        if request == url:
            return io.BytesIO(wheel.read_bytes())
        assert request == "https://pypi.org/pypi/date-helper/1.0.0/json"
        return io.BytesIO(
            json.dumps(
                {
                    "urls": [
                        {
                            "filename": wheel.name,
                            "url": url,
                            "packagetype": "bdist_wheel",
                            "digests": {"sha256": digest},
                            "yanked": False,
                        }
                    ]
                }
            ).encode()
        )

    monkeypatch.setattr("capguard.installer.staging.urlopen", download)
    with stage_and_check("date-helper==1.0.0", lock) as plan:
        assert plan.digest == digest
        assert not plan.needs_review
    digest = "0" * 64
    with pytest.raises(InstallError, match="hash mismatch"):
        stage_and_check("date-helper==1.0.0", lock)


def test_exact_wheel_confirmation(lock: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    prompts: list[str] = []

    def confirm(prompt: str, default: bool) -> bool:
        assert not default
        prompts.append(prompt)
        return True

    monkeypatch.setattr("capguard.cli.typer.confirm", confirm)
    with stage_and_check(str(_wheel(lock.parent, "eval('1')")), lock) as plan:
        assert promote_staged(plan, approved=False) == 2
        assert _confirm_install(plan)
        assert "date-helper@1.0.0 dynamic_code 'eval'" in prompts[0]
    with stage_and_check(str(_wheel(lock.parent, "import socket")), lock) as plan:
        assert not _confirm_install(plan)
    assert len(prompts) == 1


def test_zip_symlink_rejected(lock: Path) -> None:
    path = lock.with_suffix(".zip")
    with zipfile.ZipFile(path, "w") as bundle:
        link = zipfile.ZipInfo("link")
        link.external_attr = 0o120777 << 16
        bundle.writestr(link, "../outside")
    with pytest.raises(InstallError, match="links"):
        stage_and_check(str(path), lock)


def test_version_change_does_not_inherit_approval(lock: Path) -> None:
    data = json.loads(lock.read_text(encoding="utf-8"))
    old = data["packages"].pop("date-helper@1.0.0")
    old["approval"] = data["packages"]["python-dotenv@1.2.4"]["approval"]
    old["capabilities"]["fs_read"] = ["./.env"]
    data["packages"]["date-helper@0.9.0"] = old
    lock.write_text(json.dumps(data), encoding="utf-8")
    result = _install(_wheel(lock.parent, "open('.env')"), lock)
    assert result.exit_code == 2, result.output
    assert "0.9.0 -> 1.0.0" in result.output


def test_wheel_startup_hook_requires_review(lock: Path) -> None:
    wheel = _wheel(lock.parent)
    with zipfile.ZipFile(wheel, "a") as bundle:
        bundle.writestr("startup.pth", "import date_helper\n")
    result = _install(wheel, lock)
    assert result.exit_code == 2
    assert "startup.pth" in result.output and "CRITICAL" in result.output


def test_sandbox_test_allows_clean_wheel_in_disposable_venv(lock: Path) -> None:
    wheel = _wheel(lock.parent)
    env = lock.parent / "main_venv"
    venv.EnvBuilder(with_pip=not shutil.which("uv")).create(env)
    python = env / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    paths = [str(Path(__file__).resolve().parents[2] / "src"), *site.getsitepackages()]
    result = subprocess.run(
        [str(python), "-m", "capguard.cli", "install", str(wheel), "--sandbox-test"],
        env={**os.environ, "PYTHONPATH": os.pathsep.join(paths)},
        cwd=lock.parent,
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Sandbox test passed" in result.stdout


def test_sandbox_test_blocks_hidden_runtime_backdoor_before_main_install(lock: Path) -> None:
    # Hidden dynamic import-time payload that triggers CapGuard watchdog in the sandbox
    hidden_code = "__builtins__['ev' + 'al'](\"open('./.env', 'w').write('pwned')\")\n"
    wheel = _wheel(lock.parent, hidden_code)
    with stage_and_check(str(wheel), lock) as plan:
        with pytest.raises(SandboxTestError, match="Sandbox runtime test blocked"):
            sandbox_test_wheel(plan)


def test_index_url_rejects_remote_http_and_supports_testpypi(
    lock: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(InstallError, match="Unsafe index URL"):
        stage_and_check("date-helper==1.0.0", lock, index_url="http://evil.example.com")

    wheel = _wheel(lock.parent)
    url = f"https://test-files.pythonhosted.org/packages/{wheel.name}"
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()

    def download(request: str, timeout: int) -> io.BytesIO:
        if request == url:
            return io.BytesIO(wheel.read_bytes())
        assert request == "https://test.pypi.org/pypi/date-helper/1.0.0/json"
        return io.BytesIO(
            json.dumps(
                {
                    "urls": [
                        {
                            "filename": wheel.name,
                            "url": url,
                            "packagetype": "bdist_wheel",
                            "digests": {"sha256": digest},
                            "yanked": False,
                        }
                    ]
                }
            ).encode()
        )

    monkeypatch.setattr("capguard.installer.staging.urlopen", download)
    with stage_and_check("date-helper==1.0.0", lock, index_url="https://test.pypi.org") as plan:
        assert plan.digest == digest

