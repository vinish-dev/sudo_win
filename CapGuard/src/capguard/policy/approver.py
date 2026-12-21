"""Scoped package capability approval writer (POLICY_RULES.md Section 3)."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from capguard.policy.models import (
    ApprovalInfo,
    Capabilities,
    Lockfile,
    PackageEntry,
    parse_lockfile,
)
from capguard.policy.rules import classify_env_key, classify_fs_target
from capguard.policy.serializer import normalize_lockfile, normalize_posix_path, serialize_lockfile

ApprovalAction = Literal["fs_read", "fs_write", "env_read", "network", "subprocess"]

FORBIDDEN_WILDCARDS = frozenset({"*", "**", "/", "0.0.0.0", "all"})


class ApprovalError(ValueError):
    """Raised when an approval request violates scoping or lockfile invariants."""


class WildcardApprovalError(ApprovalError):
    """Raised when an approval attempts a forbidden wildcard or global grant."""


class CriticalConfirmationError(ApprovalError):
    """Raised when approving a CRITICAL capability without --confirm-critical."""


def authorized_capabilities(entry: PackageEntry) -> Capabilities:
    """Project a v1 scan onto effective grants without modifying the scan."""
    if entry.approval.status == "approved" and entry.approval.approved_at:
        return entry.capabilities
    caps = entry.capabilities.model_copy(deep=True)
    baseline = entry.approval.status == "auto-baseline"
    caps.fs_read = [
        path for path in caps.fs_read if baseline and classify_fs_target(path) in {"LOW", "MEDIUM"}
    ]
    caps.fs_write = [
        path
        for path in caps.fs_write
        if baseline and classify_fs_target(path, is_write=True) == "LOW"
    ]
    caps.env_read.allow = [
        key for key in caps.env_read.allow if baseline and classify_env_key(key) == "MEDIUM"
    ]
    caps.env_read.deny_sensitive = True
    caps.network.enabled = False
    caps.network.allow_hosts = []
    caps.subprocess.enabled = False
    caps.subprocess.allow_executables = []
    return caps


def _validate_target_not_wildcard(target: str) -> None:
    stripped = target.strip()
    if not stripped:
        raise ApprovalError("approval target must be non-empty")
    if stripped.lower() in FORBIDDEN_WILDCARDS or stripped in {"/*", "\\", "\\*"}:
        raise WildcardApprovalError(f"wildcard or global target is forbidden: {target!r}")
    if any(char in stripped for char in "*?[]"):
        raise WildcardApprovalError(f"wildcard-only target is forbidden: {target!r}")


def _is_critical_approval(action: ApprovalAction, target: str) -> bool:
    if action == "fs_read":
        return classify_fs_target(target, is_write=False) == "CRITICAL"
    if action == "fs_write":
        return classify_fs_target(target, is_write=True) == "CRITICAL"
    if action == "env_read":
        return classify_env_key(target, deny_sensitive=True) == "CRITICAL"
    if action in {"network", "subprocess"}:
        return True
    return False


def _utc_now_ms() -> str:
    now = datetime.now(UTC)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def approve_rule(
    lock_path: Path,
    package_id: str,
    action: ApprovalAction,
    target: str,
    *,
    reason: str = "Approved via CLI",
    approved_by_note: str | None = "Approved via CLI",
    confirm_critical: bool = False,
    workspace_root: Path | None = None,
) -> tuple[PackageEntry, str | None]:
    """Atomically apply a scoped approval for exact package_id + action + target.

    Returns (updated_entry, symlink_warning_or_none).
    """
    _validate_target_not_wildcard(target)

    if not lock_path.exists():
        raise ApprovalError(f"lockfile not found: {lock_path}")

    lockfile: Lockfile = parse_lockfile(lock_path.read_text(encoding="utf-8"))
    if package_id not in lockfile.packages:
        raise ApprovalError(f"package {package_id!r} not found in {lock_path}")

    normalized_target = target.strip()
    symlink_warning: str | None = None

    if action in {"fs_read", "fs_write"}:
        normalized_target = normalize_posix_path(normalized_target)
        ws = (workspace_root or lock_path.parent).resolve()
        candidate = (ws / normalized_target.lstrip("./")).expanduser()
        if candidate.is_symlink():
            real_target = os.path.realpath(candidate)
            try:
                common = os.path.commonpath([str(ws), real_target])
                in_ws = common == str(ws)
            except ValueError:
                in_ws = False
            if not in_ws:
                symlink_warning = (
                    f"symlink {normalized_target} resolves outside workspace to {real_target}"
                )

    if _is_critical_approval(action, normalized_target) and not confirm_critical:
        raise CriticalConfirmationError(
            f"approving CRITICAL {action} target {normalized_target!r} requires --confirm-critical"
        )

    entry = lockfile.packages[package_id]
    if entry.approval.status == "blocked":
        raise ApprovalError("Cannot grant permissions to a blocked package")
    # Never promote unrelated scanner observations on the first scoped approval.
    entry.capabilities = authorized_capabilities(entry)
    caps = entry.capabilities

    if action == "fs_read" and normalized_target not in caps.fs_read:
        caps.fs_read.append(normalized_target)
    elif action == "fs_write" and normalized_target not in caps.fs_write:
        caps.fs_write.append(normalized_target)
    elif action == "env_read" and normalized_target not in caps.env_read.allow:
        caps.env_read.allow.append(normalized_target)
    elif action == "network":
        caps.network.enabled = True
        if normalized_target not in caps.network.allow_hosts:
            caps.network.allow_hosts.append(normalized_target)
    elif action == "subprocess":
        caps.subprocess.enabled = True
        if normalized_target not in caps.subprocess.allow_executables:
            caps.subprocess.allow_executables.append(normalized_target)

    entry.approval = ApprovalInfo(
        status="approved",
        approved_at=_utc_now_ms(),
        approved_by_note=approved_by_note,
        reason=reason,
    )

    normalized = normalize_lockfile(lockfile)
    content = serialize_lockfile(normalized)
    tmp_path = lock_path.with_name(f".{lock_path.name}.tmp")
    with open(tmp_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_path, lock_path)

    return normalized.packages[package_id], symlink_warning
