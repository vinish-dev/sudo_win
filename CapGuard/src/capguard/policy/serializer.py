"""Deterministic normalization and serialization for capguard-lock.json."""

from __future__ import annotations

import json
import os
import posixpath
from pathlib import Path

from capguard.policy.models import (
    Capabilities,
    EnvReadCapability,
    Lockfile,
    NetworkCapability,
    PackageEntry,
    SchemaValidationError,
    SubprocessCapability,
    parse_lockfile,
)


def normalize_posix_path(raw_path: str) -> str:
    """Normalize a path to POSIX forward slashes, anchoring relative paths with './'."""
    if not raw_path or not raw_path.strip():
        raise ValueError("path must be non-empty")

    posix = raw_path.replace("\\", "/")
    if posix in {"*", "/"}:
        raise ValueError(f"forbidden wildcard/root path: {raw_path!r}")

    is_abs = posix.startswith("/")
    collapsed = posixpath.normpath(posix)

    if collapsed in {"*", "/"}:
        raise ValueError(f"forbidden wildcard/root path: {raw_path!r}")

    if is_abs:
        return collapsed

    if collapsed == ".":
        return "./"
    if collapsed.startswith("../"):
        return collapsed
    return f"./{collapsed}"


def _dedup_sort(values: list[str]) -> list[str]:
    return sorted(set(values))


def _dedup_sort_paths(values: list[str]) -> list[str]:
    return sorted({normalize_posix_path(v) for v in values})


def normalize_lockfile(lockfile: Lockfile) -> Lockfile:
    """Return a copy of lockfile with normalized paths, sorted keys, and sorted/unique arrays."""
    normalized_packages: dict[str, PackageEntry] = {}
    for pkg_key in sorted(lockfile.packages.keys()):
        entry = lockfile.packages[pkg_key]
        caps = entry.capabilities
        norm_caps = Capabilities(
            fs_read=_dedup_sort_paths(caps.fs_read),
            fs_write=_dedup_sort_paths(caps.fs_write),
            env_read=EnvReadCapability(
                allow=_dedup_sort(caps.env_read.allow),
                deny_sensitive=caps.env_read.deny_sensitive,
            ),
            network=NetworkCapability(
                enabled=caps.network.enabled,
                allow_hosts=_dedup_sort(caps.network.allow_hosts),
            ),
            subprocess=SubprocessCapability(
                enabled=caps.subprocess.enabled,
                allow_executables=_dedup_sort(caps.subprocess.allow_executables),
            ),
        )
        normalized_packages[pkg_key] = PackageEntry(
            direct=entry.direct,
            source=entry.source,
            install_scripts_detected=_dedup_sort(entry.install_scripts_detected),
            dynamic_code_flags=sorted(set(entry.dynamic_code_flags)),
            capabilities=norm_caps,
            approval=entry.approval,
        )

    return Lockfile(
        schema_version=lockfile.schema_version,
        generated_at_utc=lockfile.generated_at_utc,
        ecosystem=lockfile.ecosystem,
        project_root_hash=lockfile.project_root_hash,
        packages=normalized_packages,
    )


def serialize_lockfile(lockfile: Lockfile) -> str:
    """Serialize lockfile as deterministic 2-space UTF-8 JSON with a single LF trailing newline."""
    normalized = normalize_lockfile(lockfile)
    payload = normalized.model_dump(mode="json")
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _same_material_content(existing: Lockfile, candidate: Lockfile) -> bool:
    return (
        existing.schema_version == candidate.schema_version
        and existing.ecosystem == candidate.ecosystem
        and existing.project_root_hash == candidate.project_root_hash
        and existing.packages == candidate.packages
    )


def write_lockfile(lockfile: Lockfile, path: Path) -> bool:
    """Write capguard-lock.json atomically unless material content is unchanged.

    Returns True if the file was written, False if skipped as a no-op.
    """
    normalized = normalize_lockfile(lockfile)
    if path.exists():
        try:
            existing = normalize_lockfile(parse_lockfile(path.read_text(encoding="utf-8")))
            if _same_material_content(existing, normalized):
                return False
        except (OSError, SchemaValidationError):
            pass

    content = serialize_lockfile(normalized)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.tmp")
    with open(tmp_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_path, path)
    return True
