"""Project manifest and installed environment scanner."""

from __future__ import annotations

import importlib.metadata as importlib_metadata
import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from capguard.scanner.ast_analyzer import CandidateCapabilities, scan_package

_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


@dataclass(frozen=True)
class DiscoveredPackage:
    package_id: str
    name: str
    version: str
    direct: bool
    registry: str
    resolved_url: str
    integrity_hash: str | None
    capabilities: CandidateCapabilities


def _normalize_dist_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def read_direct_dependencies(project_root: Path) -> set[str]:
    """Read normalized direct dependency names from pyproject.toml or requirements.txt."""
    direct: set[str] = set()
    pyproject = project_root / "pyproject.toml"
    if pyproject.exists():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            deps = data.get("project", {}).get("dependencies", [])
            for spec in deps:
                if isinstance(spec, str):
                    match = _REQ_NAME_RE.match(spec)
                    if match:
                        direct.add(_normalize_dist_name(match.group(1)))
        except (OSError, tomllib.TOMLDecodeError):
            pass

    req_txt = project_root / "requirements.txt"
    if req_txt.exists():
        try:
            for line in req_txt.read_text(encoding="utf-8").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or stripped.startswith("-"):
                    continue
                match = _REQ_NAME_RE.match(stripped)
                if match:
                    direct.add(_normalize_dist_name(match.group(1)))
        except OSError:
            pass

    return direct


def _read_direct_url_info(dist: importlib_metadata.Distribution) -> tuple[str, str | None]:
    raw = dist.read_text("direct_url.json")
    if raw:
        try:
            info = json.loads(raw)
            url = info.get("url")
            archive = info.get("archive_info", {})
            hashes = archive.get("hashes", {})
            integrity = None
            if "sha256" in hashes:
                integrity = f"sha256-{hashes['sha256']}"
            elif "sha512" in hashes:
                integrity = f"sha512-{hashes['sha512']}"
            if isinstance(url, str) and url:
                return url, integrity
        except json.JSONDecodeError:
            pass
    name = dist.metadata.get("Name", "unknown")
    version = dist.version or "0.0.0"
    return f"https://pypi.org/simple/{_normalize_dist_name(name)}/#{version}", None


def _resolve_dist_source_dirs(dist: importlib_metadata.Distribution) -> list[Path]:
    base = Path(str(dist.locate_file(""))).resolve()
    top_level = dist.read_text("top_level.txt")
    if top_level:
        dirs: list[Path] = []
        for entry in top_level.splitlines():
            clean = entry.strip()
            if not clean or clean in {".", ".."}:
                continue
            pkg_dir = base / clean
            pkg_file = base / f"{clean}.py"
            if pkg_dir.exists():
                dirs.append(pkg_dir)
            elif pkg_file.exists():
                dirs.append(pkg_file)
        if dirs:
            return dirs

    files = dist.files or []
    roots: set[Path] = set()
    for rel in files:
        parts = Path(str(rel)).parts
        if not parts:
            continue
        first = parts[0]
        if first in {".", "..", "__pycache__"} or first.endswith((".dist-info", ".data")):
            continue
        candidate = (base / first).resolve()
        if candidate != base and candidate.parent == base and candidate.exists():
            roots.add(candidate)
    return sorted(roots)


def scan_project(
    root: Path,
    *,
    site_packages: Path | None = None,
    exclude_self: bool = True,
) -> dict[str, DiscoveredPackage]:
    """Scan installed Python distributions for a project without executing package code."""
    direct_names = read_direct_dependencies(root)
    if site_packages is not None:
        dists = importlib_metadata.distributions(path=[str(site_packages)])
    else:
        dists = importlib_metadata.distributions()

    discovered: dict[str, DiscoveredPackage] = {}
    for dist in dists:
        raw_name = dist.metadata.get("Name")
        if not raw_name:
            continue
        norm_name = _normalize_dist_name(raw_name)
        if exclude_self and norm_name == "capguard":
            continue

        version = dist.version or "0.0.0"
        pkg_id = f"{norm_name}@{version}"
        resolved_url, integrity_hash = _read_direct_url_info(dist)

        caps = CandidateCapabilities()
        for src_path in _resolve_dist_source_dirs(dist):
            caps.merge(scan_package(src_path, ecosystem="python"))

        discovered[pkg_id] = DiscoveredPackage(
            package_id=pkg_id,
            name=norm_name,
            version=version,
            direct=norm_name in direct_names,
            registry="pypi",
            resolved_url=resolved_url,
            integrity_hash=integrity_hash,
            capabilities=caps,
        )

    return dict(sorted(discovered.items()))
