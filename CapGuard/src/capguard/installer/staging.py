"""Acquire archives as data, inspect them, then gate promotion of the same bytes."""

import ast
import hashlib
import json
import ntpath
import os
import shutil
import site
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import venv
import zipfile
from dataclasses import dataclass, replace
from email.parser import BytesHeaderParser
from pathlib import Path, PureWindowsPath
from typing import BinaryIO
from urllib.parse import urlparse
from urllib.request import urlopen

from packaging.requirements import Requirement
from packaging.tags import sys_tags
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version

from capguard.policy import DiffReport, diff_policies, parse_lockfile
from capguard.scan_lock import build_lockfile
from capguard.scanner import (
    CandidateCapabilities,
    DiscoveredPackage,
    scan_package,
    scan_python_source,
)
from capguard.store.jsonl_store import read_events

_MAX_BYTES = 256 * 1024 * 1024
_MAX_FILES = 10000


class InstallError(ValueError):
    """The candidate cannot be safely inspected or installed."""


class SandboxTestError(InstallError):
    """Raised when a staged wheel fails isolated sandbox runtime verification."""


def _copy(source: BinaryIO, destination: Path, remaining: int) -> int:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("xb") as output:
        while chunk := source.read(65536):
            remaining -= len(chunk)
            if remaining < 0:
                raise InstallError("Package exceeds staging size limit")
            output.write(chunk)
    return remaining


def _destination(root: Path, name: str) -> Path:
    parts = name.removesuffix("/").split("/")
    if any(
        part in {"", ".", ".."}
        or part.endswith((" ", "."))
        or any(c in part for c in "\\:\0")
        or (
            ntpath.isreserved(part)
            if hasattr(ntpath, "isreserved")
            else PureWindowsPath(part).is_reserved()
        )
        for part in parts
    ):
        raise InstallError("Unsafe archive path")
    path = root.joinpath(*parts)
    if not path.resolve().is_relative_to(root):
        raise InstallError("Archive path escapes staging")
    return path


def _extract(archive: Path, root: Path) -> None:
    remaining = _MAX_BYTES
    seen: set[str] = set()

    def destination(name: str) -> Path:
        path = _destination(root, name)
        key = path.as_posix().casefold()
        if key in seen or len(seen) >= _MAX_FILES:
            raise InstallError("Duplicate or excessive archive entries")
        seen.add(key)
        return path

    if archive.suffix in {".whl", ".zip"}:
        with zipfile.ZipFile(archive) as bundle:
            for item in bundle.infolist():
                path = destination(item.orig_filename)
                kind = stat.S_IFMT(item.external_attr >> 16)
                if kind not in (0, stat.S_IFDIR if item.is_dir() else stat.S_IFREG):
                    raise InstallError("Archive links and special files are forbidden")
                if not item.is_dir():
                    with bundle.open(item) as source:
                        remaining = _copy(source, path, remaining)
    else:
        with tarfile.open(archive, "r:*") as tar:
            for member in tar:
                path = destination(member.name)
                if member.isdir():
                    continue
                if not member.isfile() or member.issparse():
                    raise InstallError("Archive links and special files are forbidden")
                stream = tar.extractfile(member)
                if stream is None:
                    raise InstallError("Unreadable archive member")
                with stream:
                    remaining = _copy(stream, path, remaining)


def _digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _validate_index_url(index_url: str | None) -> tuple[str, tuple[str, ...]]:
    if not index_url:
        return "https://pypi.org", ("https://files.pythonhosted.org/",)
    clean = index_url.strip().rstrip("/")
    if clean.endswith("/simple"):
        clean = clean[: -len("/simple")]
    parsed = urlparse(clean)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https" and host:
        pass
    elif parsed.scheme == "http" and host in {"127.0.0.1", "localhost"}:
        pass
    else:
        raise InstallError(f"Unsafe index URL (require https or loopback http): {index_url!r}")
    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")
    allowed_prefixes = (
        f"{parsed.scheme}://{parsed.netloc}/",
        "https://files.pythonhosted.org/",
        "https://test-files.pythonhosted.org/",
    )
    return base, allowed_prefixes


def _fetch(spec: str, directory: Path, *, index_url: str | None = None) -> Path:
    local = Path(spec)
    if local.is_file():
        if not local.name.endswith((".whl", ".zip", ".tar.gz", ".tar.bz2", ".tar.xz", ".tar")):
            raise InstallError("Expected a wheel or source archive")
        archive = directory / local.name
        with local.open("rb") as source:
            _copy(source, archive, _MAX_BYTES)
        return archive

    # Raw PyPI downloads avoid running build backends even for metadata discovery.
    req = Requirement(spec)
    pins = list(req.specifier)
    if (
        req.url
        or req.extras
        or req.marker
        or (pins and (len(pins) != 1 or pins[0].operator != "==" or "*" in pins[0].version))
    ):
        raise InstallError("Use a local archive, package name or name==version")
    name = canonicalize_name(req.name)
    pin = f"/{Version(pins[0].version)}" if pins else ""
    base_url, allowed_prefixes = _validate_index_url(index_url)
    with urlopen(f"{base_url}/pypi/{name}{pin}/json", timeout=30) as response:
        release = json.load(response)
    tags = set(sys_tags())
    for file in sorted(release["urls"], key=lambda f: f["packagetype"] != "bdist_wheel"):
        filename = file["filename"]
        if (
            file["yanked"]
            or "/" in filename
            or not file["url"].startswith(allowed_prefixes)
        ):
            continue
        if filename.endswith(".whl"):
            if not parse_wheel_filename(filename)[3] & tags:
                continue
        elif not filename.endswith((".tar.gz", ".zip")):
            continue
        archive = _destination(directory, filename)
        with urlopen(file["url"], timeout=30) as source:
            _copy(source, archive, _MAX_BYTES)
        if _digest(archive) != file["digests"]["sha256"]:
            raise InstallError("Downloaded artifact hash mismatch")
        return archive
    raise InstallError("No compatible release archive found")


def _identity(root: Path, archive: Path) -> tuple[str, str]:
    wheel = archive.suffix == ".whl"
    metadata = list(root.glob("*.dist-info/METADATA" if wheel else "*/PKG-INFO"))
    if not wheel and (root / "PKG-INFO").is_file():
        metadata.append(root / "PKG-INFO")
    if len(metadata) != 1:
        raise InstallError("Expected one static METADATA or PKG-INFO record")
    with metadata[0].open("rb") as stream:
        headers = BytesHeaderParser().parse(stream)
    if len(headers.get_all("Name", [])) != 1 or len(headers.get_all("Version", [])) != 1:
        raise InstallError("Missing or ambiguous package identity")
    name = canonicalize_name(headers["Name"], validate=True)
    version = Version(headers["Version"])
    if wheel:
        dist, ver, _, tags = parse_wheel_filename(archive.name)
        if (dist, ver) != (name, version) or not tags.intersection(sys_tags()):
            raise InstallError("Incompatible wheel or mismatched identity")
    return name, str(version)


@dataclass
class InstallPlan:
    package_id: str
    archive: Path
    digest: str
    scripts: list[str]
    report: DiffReport
    temporary: tempfile.TemporaryDirectory

    @property
    def needs_review(self) -> bool:
        return self.report.has_blocking_jumps or bool(self.scripts)

    def __enter__(self) -> "InstallPlan":
        return self

    def __exit__(self, *args: object) -> None:
        self.temporary.cleanup()


def stage_and_check(
    pkg_spec: str,
    lock_path: Path,
    *,
    index_url: str | None = None,
) -> InstallPlan:
    baseline = parse_lockfile(lock_path.read_text(encoding="utf-8"))
    if baseline.ecosystem != "python":
        raise InstallError("Expected a Python lockfile")
    temp = tempfile.TemporaryDirectory(prefix="capguard-")
    try:
        directory = Path(temp.name).resolve()
        archive = _fetch(pkg_spec, directory, index_url=index_url)
        root = directory / "unpacked"
        root.mkdir()
        _extract(archive, root)
        name, version = _identity(root, archive)
        if not Path(pkg_spec).is_file():
            req = Requirement(pkg_spec)
            if name != canonicalize_name(req.name) or (
                req.specifier and not req.specifier.contains(version, prereleases=True)
            ):
                raise InstallError("Registry package identity mismatch")
        package_id = f"{name}@{version}"
        digest = _digest(archive)
        caps = scan_package(root)
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            if path.suffix.lower() == ".py":
                # Phase 1 tolerates parse failures. Installation must fail closed.
                raw = path.read_text(encoding="utf-8")
                source = raw.removeprefix("\ufeff")
                ast.parse(source)
                if path.suffix != ".py" or "__pycache__" in path.parts or source != raw:
                    caps.merge(scan_python_source(source))
            if path.name == "pyproject.toml" and archive.suffix != ".whl":
                project = tomllib.loads(path.read_text(encoding="utf-8"))
                if "build-system" in project:
                    caps.install_scripts_detected.add("pyproject.toml:build-system")
            if path.suffix.lower() == ".pth" or path.name.lower() in {
                "setup.py",
                "sitecustomize.py",
                "usercustomize.py",
            }:
                caps.install_scripts_detected.add(path.name)
        previous = [key for key in baseline.packages if key.split("@")[0] == name]
        if any(baseline.packages[key].approval.status == "blocked" for key in previous):
            raise InstallError("Package blocked by policy")
        package = DiscoveredPackage(
            package_id, name, version, True, "pypi", archive.name, f"sha256-{digest}", caps
        )
        candidate = build_lockfile(lock_path.parent, {package_id: package})
        for key, entry in baseline.packages.items():
            if key not in previous:
                candidate.packages[key] = entry
        # Drop version-specific grants only in this in-memory comparison.
        for key in previous:
            if key != package_id and baseline.packages[key].approval.status == "approved":
                empty = replace(package, capabilities=CandidateCapabilities())
                baseline.packages[key] = build_lockfile(lock_path.parent, {key: empty}).packages[
                    key
                ]
        report = diff_policies(baseline, candidate)
        return InstallPlan(
            package_id, archive, digest, sorted(caps.install_scripts_detected), report, temp
        )
    except BaseException:
        temp.cleanup()
        raise


def promote_staged(plan: InstallPlan, approved: bool) -> int:
    """Only install a reviewed local wheel. Never ask a resolver to fetch dependencies."""
    if plan.needs_review and not approved:
        return 2
    if plan.archive.suffix != ".whl":
        raise InstallError("Source distributions are inspection-only")
    if sys.prefix == sys.base_prefix:
        raise InstallError("Activate a virtual environment before installing")
    if _digest(plan.archive) != plan.digest:
        raise InstallError("Staged wheel changed after inspection")
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.upper().startswith(("UV_", "PIP_", "PYTHON"))
    }
    env["PIP_CONFIG_FILE"] = os.devnull
    uv = shutil.which("uv")
    if uv:
        command = [
            uv,
            "pip",
            "install",
            "--python",
            sys.executable,
            "--no-config",
            "--offline",
            "--no-cache",
            "--no-build",
            "--reinstall",
        ]
    else:
        command = [
            sys.executable,
            "-I",
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-input",
            "--no-cache-dir",
            "--only-binary=:all:",
            "--force-reinstall",
        ]
    result = subprocess.run(
        [*command, "--no-deps", "--no-index", str(plan.archive)],
        cwd=plan.archive.parent,
        env=env,
        capture_output=True,
        stdin=subprocess.DEVNULL,
    )
    if result.returncode:
        raise InstallError(
            "Wheel installation failed; check compatibility and uv or pip availability"
        )
    return 0


def _wheel_top_level_modules(wheel_path: Path) -> list[str]:
    modules: set[str] = set()
    with zipfile.ZipFile(wheel_path) as bundle:
        for name in bundle.namelist():
            if name.endswith(".dist-info/top_level.txt"):
                raw = bundle.read(name).decode("utf-8", errors="replace")
                for line in raw.splitlines():
                    clean = line.strip()
                    if clean and clean.isidentifier():
                        modules.add(clean)
        if not modules:
            for name in bundle.namelist():
                top = name.split("/", 1)[0]
                if top.endswith(".dist-info") or top.endswith(".data"):
                    continue
                mod = top[:-3] if top.endswith(".py") else top
                if mod and mod.isidentifier():
                    modules.add(mod)
    return sorted(modules)


def sandbox_test_wheel(plan: InstallPlan) -> None:
    """Test-import a staged wheel in an isolated disposable venv under CapGuard enforcement."""
    if plan.archive.suffix != ".whl":
        raise InstallError("Only wheel archives can be sandbox-tested")
    if _digest(plan.archive) != plan.digest:
        raise InstallError("Staged wheel changed after inspection")

    modules = _wheel_top_level_modules(plan.archive)
    if not modules:
        return

    with tempfile.TemporaryDirectory(prefix="capguard-sandbox-") as tmp_dir:
        sb_dir = Path(tmp_dir).resolve()
        sb_venv = sb_dir / "venv"
        venv.EnvBuilder(with_pip=not shutil.which("uv")).create(sb_venv)
        sb_python = sb_venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")

        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.upper().startswith(("UV_", "PIP_", "PYTHON"))
        }
        clean_env["PIP_CONFIG_FILE"] = os.devnull

        uv = shutil.which("uv")
        if uv:
            install_cmd = [
                uv, "pip", "install", "--python", str(sb_python),
                "--no-config", "--offline", "--no-cache", "--no-build",
                "--no-deps", "--no-index", str(plan.archive),
            ]
        else:
            install_cmd = [
                str(sb_python), "-I", "-m", "pip", "install",
                "--disable-pip-version-check", "--no-input", "--no-cache-dir",
                "--only-binary=:all:", "--no-deps", "--no-index", str(plan.archive),
            ]
        inst = subprocess.run(
            install_cmd, cwd=sb_dir, env=clean_env, capture_output=True, stdin=subprocess.DEVNULL
        )
        if inst.returncode:
            raise SandboxTestError("Failed to install wheel into isolated sandbox")

        sb_lock = sb_dir / "capguard-lock.json"
        sb_lock.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "generated_at_utc": "2026-12-20T00:00:00.000Z",
                    "ecosystem": "python",
                    "project_root_hash": "sha256-" + ("0" * 64),
                    "packages": {},
                }
            ),
            encoding="utf-8",
        )
        sb_log = sb_dir / "events.jsonl"
        import_stmt = "; ".join(f"import {m}" for m in modules)
        (sb_dir / "probe_import.py").write_text(f"{import_stmt}\n", encoding="utf-8")

        capguard_src = str(Path(__file__).resolve().parents[2])
        runner_env = clean_env.copy()
        extra_paths = [capguard_src, *site.getsitepackages(), *sys.path]
        if os.environ.get("PYTHONPATH"):
            extra_paths.extend(os.environ["PYTHONPATH"].split(os.pathsep))
        runner_env["PYTHONPATH"] = os.pathsep.join(dict.fromkeys(p for p in extra_paths if p))

        probe = subprocess.run(
            [
                sys.executable, "-m", "capguard.cli", "run", "--enforce",
                "--lock", str(sb_lock), "--log", str(sb_log), "--path", str(sb_dir),
                "--", str(sb_python), "-m", "probe_import",
            ],
            cwd=sb_dir,
            env=runner_env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        blocks = [ev for ev in read_events(sb_log) if ev.get("decision") == "block"]
        if probe.returncode != 0 or blocks:
            detail = (
                f"{blocks[0]['action']} on {blocks[0]['target']}"
                if blocks
                else (probe.stderr.strip().splitlines()[-1] if probe.stderr.strip() else "failed")
            )
            raise SandboxTestError(f"Sandbox runtime test blocked {plan.package_id}: {detail}")
