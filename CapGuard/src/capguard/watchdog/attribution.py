"""Stack-frame package resolver implementing ARCHITECTURE.md Section 4."""

from __future__ import annotations

import importlib.metadata as importlib_metadata
import json
import os
import re
import sys
import sysconfig
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from capguard.store.jsonl_store import StackFrame

CallerKind = Literal["app", "package", "unknown"]


@dataclass(frozen=True)
class Attribution:
    kind: CallerKind
    package_id: str | None
    frame_path: str


def _normalize_dist_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _is_under_dir(path_str: str, dir_str: str) -> bool:
    if not path_str or not dir_str:
        return False
    try:
        return os.path.commonpath([path_str, dir_str]) == dir_str
    except ValueError:
        return False


def _norm_case(path_str: str) -> str:
    return os.path.normcase(os.path.abspath(path_str))


class PackageResolver:
    """Startup-cached mapping from filesystem paths to canonical name@version."""

    def __init__(self, *, exclude_self: bool = True) -> None:
        self._dir_to_pkg: list[tuple[str, str]] = []
        self._file_to_pkg: dict[str, str] = {}
        self._stdlib_dirs: list[str] = self._collect_stdlib_dirs()
        self._site_packages_dirs: list[str] = self._collect_site_packages_dirs()
        self._build_package_map(exclude_self=exclude_self)

    @staticmethod
    def _collect_stdlib_dirs() -> list[str]:
        candidates = {
            sysconfig.get_path("stdlib"),
            sysconfig.get_path("platstdlib"),
        }
        result = []
        for c in candidates:
            if c and os.path.exists(c):
                result.append(_norm_case(c))
        return sorted(set(result))

    @staticmethod
    def _collect_site_packages_dirs() -> list[str]:
        candidates = {
            sysconfig.get_path("purelib"),
            sysconfig.get_path("platlib"),
        }
        for entry in sys.path:
            if "site-packages" in entry or "dist-packages" in entry:
                candidates.add(entry)
        result = []
        for c in candidates:
            if c and os.path.exists(c):
                result.append(_norm_case(c))
        return sorted(set(result))

    def _build_package_map(self, *, exclude_self: bool) -> None:
        dir_map: dict[str, str] = {}
        for dist in importlib_metadata.distributions():
            raw_name = dist.metadata.get("Name")
            if not raw_name:
                continue
            norm_name = _normalize_dist_name(raw_name)
            if exclude_self and norm_name == "capguard":
                continue
            version = dist.version or "0.0.0"
            pkg_id = f"{norm_name}@{version}"

            base = Path(str(dist.locate_file(""))).resolve()
            self._register_editable_dir(dist, pkg_id, dir_map)

            top_level = dist.read_text("top_level.txt")
            if top_level:
                for line in top_level.splitlines():
                    mod = line.strip()
                    if not mod or mod in {".", ".."}:
                        continue
                    mod_dir = base / mod
                    mod_file = base / f"{mod}.py"
                    if mod_dir.is_dir():
                        dir_map[_norm_case(str(mod_dir))] = pkg_id
                    elif mod_file.is_file():
                        self._file_to_pkg[_norm_case(str(mod_file))] = pkg_id

            for rel in dist.files or []:
                parts = Path(str(rel)).parts
                if not parts:
                    continue
                first = parts[0]
                if first in {".", "..", "__pycache__"} or first.endswith((".dist-info", ".data")):
                    continue
                full = base / rel
                if full.suffix == ".py" and full.is_file():
                    self._file_to_pkg.setdefault(_norm_case(str(full)), pkg_id)
                top_target = base / first
                if top_target.is_dir():
                    dir_map.setdefault(_norm_case(str(top_target)), pkg_id)

        # Sort longest paths first for most-specific match
        self._dir_to_pkg = sorted(dir_map.items(), key=lambda kv: len(kv[0]), reverse=True)

    @staticmethod
    def _register_editable_dir(
        dist: importlib_metadata.Distribution,
        pkg_id: str,
        dir_map: dict[str, str],
    ) -> None:
        raw_direct = dist.read_text("direct_url.json")
        if not raw_direct:
            return
        try:
            data = json.loads(raw_direct)
        except json.JSONDecodeError:
            return
        if not data.get("dir_info", {}).get("editable"):
            return
        url = data.get("url", "")
        if isinstance(url, str) and url.startswith("file://"):
            path_part = url[len("file://") :]
            if os.name == "nt" and path_part.startswith("/") and len(path_part) > 2:
                path_part = path_part.lstrip("/")
            if os.path.exists(path_part):
                dir_map[_norm_case(path_part)] = pkg_id

    def is_stdlib(self, norm_path: str) -> bool:
        if any(_is_under_dir(norm_path, sp) for sp in self._site_packages_dirs):
            return False
        return any(_is_under_dir(norm_path, sd) for sd in self._stdlib_dirs)

    def lookup_package(self, norm_path: str) -> str | None:
        if norm_path in self._file_to_pkg:
            return self._file_to_pkg[norm_path]
        for dir_path, pkg_id in self._dir_to_pkg:
            if _is_under_dir(norm_path, dir_path):
                return pkg_id
        return None


def _is_internal_frame(filename: str) -> bool:
    if filename.startswith("<frozen ") or "importlib._bootstrap" in filename:
        return True
    norm = filename.replace("\\", "/")
    return "/capguard/watchdog/" in norm or "/capguard/store/" in norm


def _is_synthetic_frame(filename: str) -> bool:
    return filename in {"<string>", "<stdin>", "<module>"} or filename.startswith("<")


def resolve_caller(
    frames: list[traceback.FrameSummary],
    workspace_root: Path,
    resolver: PackageResolver,
) -> Attribution:
    """Resolve innermost non-stdlib caller frame to app, package@version, or unknown."""
    ws_norm = _norm_case(str(workspace_root))
    venv_norm = _norm_case(str(workspace_root / ".venv"))

    # Walk from innermost frame (end of traceback.extract_stack()) outward
    for frame in reversed(frames):
        raw_file = frame.filename
        if _is_internal_frame(raw_file):
            continue
        if _is_synthetic_frame(raw_file):
            return Attribution(kind="unknown", package_id=None, frame_path=raw_file)

        norm_file = _norm_case(raw_file)
        if resolver.is_stdlib(norm_file):
            continue

        pkg_id = resolver.lookup_package(norm_file)
        if pkg_id is not None:
            return Attribution(kind="package", package_id=pkg_id, frame_path=raw_file)

        if _is_under_dir(norm_file, ws_norm) and not _is_under_dir(norm_file, venv_norm):
            return Attribution(kind="app", package_id=None, frame_path=raw_file)

        return Attribution(kind="unknown", package_id=None, frame_path=raw_file)

    return Attribution(kind="unknown", package_id=None, frame_path="<empty>")


def extract_stack_summary(
    frames: list[traceback.FrameSummary],
    *,
    max_depth: int = 10,
) -> list[StackFrame]:
    """Sanitize up to max_depth non-internal frames into StackFrame records."""
    summary: list[StackFrame] = []
    for frame in reversed(frames):
        if _is_internal_frame(frame.filename):
            continue
        summary.append(
            StackFrame(
                file=frame.filename.replace("\\", "/"),
                line=frame.lineno or 0,
                function=frame.name or "<unknown>",
            )
        )
        if len(summary) >= max_depth:
            break
    return summary
