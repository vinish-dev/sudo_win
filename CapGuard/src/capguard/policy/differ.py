"""Permission-jump differ implementing POLICY_RULES.md Section 2 & SCHEMA_SPEC.md Section 5."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from capguard.policy.models import (
    ApprovalInfo,
    Capabilities,
    EnvReadCapability,
    Lockfile,
    NetworkCapability,
    PackageEntry,
    SourceInfo,
    SubprocessCapability,
)
from capguard.policy.rules import (
    Severity,
    classify_dynamic_flag,
    classify_env_key,
    classify_fs_target,
    max_severity,
)


class CapabilityDelta(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str
    added_values: list[str]
    severity: Severity


class PackageDiff(BaseModel):
    model_config = ConfigDict(extra="forbid")

    package_name: str
    previous_version: str | None
    new_version: str
    direct: bool
    severity: Severity
    newly_requested_capabilities: list[CapabilityDelta]
    new_dynamic_code_flags: list[str]
    requires_approval: bool
    transitive_escalation: bool = False


class DiffSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    added_packages: int
    removed_packages: int
    upgraded_packages: int
    unapproved_jumps: int


class DiffReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    generated_at_utc: str
    has_blocking_jumps: bool
    max_severity: Severity
    summary: DiffSummary
    added: list[str]
    removed: list[str]
    changes: list[PackageDiff]


def _split_pkg_id(pkg_id: str) -> tuple[str, str]:
    idx = pkg_id.rfind("@")
    if idx <= 0:
        return pkg_id, "0.0.0"
    return pkg_id[:idx], pkg_id[idx + 1 :]


def _empty_entry(direct: bool) -> PackageEntry:
    return PackageEntry(
        direct=direct,
        source=SourceInfo(registry="pypi", resolved_url="none", integrity_hash=None),
        install_scripts_detected=[],
        dynamic_code_flags=[],
        capabilities=Capabilities(
            fs_read=[],
            fs_write=[],
            env_read=EnvReadCapability(allow=[], deny_sensitive=True),
            network=NetworkCapability(enabled=False, allow_hosts=[]),
            subprocess=SubprocessCapability(enabled=False, allow_executables=[]),
        ),
        approval=ApprovalInfo(
            status="auto-baseline",
            approved_at=None,
            approved_by_note=None,
            reason="Empty baseline",
        ),
    )


def _compare_entries(
    pkg_name: str,
    prev_ver: str | None,
    new_ver: str,
    old_entry: PackageEntry,
    new_entry: PackageEntry,
) -> PackageDiff | None:
    deltas: list[CapabilityDelta] = []
    overall_sev: Severity = "NONE"
    requires_approval = False

    old_caps = old_entry.capabilities
    new_caps = new_entry.capabilities

    # 1. Network transitions
    if not old_caps.network.enabled and new_caps.network.enabled:
        hosts = sorted(new_caps.network.allow_hosts) or ["*unscoped*"]
        deltas.append(
            CapabilityDelta(action="network_connect", added_values=hosts, severity="CRITICAL")
        )
        overall_sev = max_severity(overall_sev, "CRITICAL")
        requires_approval = True
    else:
        added_hosts = sorted(set(new_caps.network.allow_hosts) - set(old_caps.network.allow_hosts))
        if added_hosts:
            deltas.append(
                CapabilityDelta(action="network_connect", added_values=added_hosts, severity="HIGH")
            )
            overall_sev = max_severity(overall_sev, "HIGH")
            requires_approval = True

    # 2. Subprocess transitions
    if not old_caps.subprocess.enabled and new_caps.subprocess.enabled:
        exes = sorted(new_caps.subprocess.allow_executables) or ["*unscoped*"]
        deltas.append(
            CapabilityDelta(action="subprocess_exec", added_values=exes, severity="CRITICAL")
        )
        overall_sev = max_severity(overall_sev, "CRITICAL")
        requires_approval = True
    else:
        added_exes = sorted(
            set(new_caps.subprocess.allow_executables) - set(old_caps.subprocess.allow_executables)
        )
        if added_exes:
            deltas.append(
                CapabilityDelta(
                    action="subprocess_exec", added_values=added_exes, severity="CRITICAL"
                )
            )
            overall_sev = max_severity(overall_sev, "CRITICAL")
            requires_approval = True

    # 3. Install scripts
    added_scripts = sorted(
        set(new_entry.install_scripts_detected) - set(old_entry.install_scripts_detected)
    )
    if added_scripts:
        deltas.append(
            CapabilityDelta(
                action="install_script", added_values=added_scripts, severity="CRITICAL"
            )
        )
        overall_sev = max_severity(overall_sev, "CRITICAL")
        requires_approval = True

    # 4. Filesystem reads
    added_reads = sorted(set(new_caps.fs_read) - set(old_caps.fs_read))
    if added_reads:
        read_sev: Severity = "NONE"
        for path in added_reads:
            read_sev = max_severity(read_sev, classify_fs_target(path, is_write=False))
        deltas.append(
            CapabilityDelta(action="fs_read", added_values=added_reads, severity=read_sev)
        )
        overall_sev = max_severity(overall_sev, read_sev)
        if read_sev in {"MEDIUM", "HIGH", "CRITICAL"}:
            requires_approval = True

    # 5. Filesystem writes
    added_writes = sorted(set(new_caps.fs_write) - set(old_caps.fs_write))
    if added_writes:
        write_sev: Severity = "NONE"
        for path in added_writes:
            write_sev = max_severity(write_sev, classify_fs_target(path, is_write=True))
        deltas.append(
            CapabilityDelta(action="fs_write", added_values=added_writes, severity=write_sev)
        )
        overall_sev = max_severity(overall_sev, write_sev)
        if write_sev in {"MEDIUM", "HIGH", "CRITICAL"}:
            requires_approval = True

    # 6. Environment variable reads
    added_env = sorted(set(new_caps.env_read.allow) - set(old_caps.env_read.allow))
    if added_env:
        env_sev: Severity = "NONE"
        for key in added_env:
            key_sev = classify_env_key(key, deny_sensitive=new_caps.env_read.deny_sensitive)
            mapped: Severity = "CRITICAL" if key_sev == "CRITICAL" else "MEDIUM"
            env_sev = max_severity(env_sev, mapped)
        deltas.append(CapabilityDelta(action="env_read", added_values=added_env, severity=env_sev))
        overall_sev = max_severity(overall_sev, env_sev)
        if env_sev == "CRITICAL" or (env_sev == "MEDIUM" and not new_entry.direct):
            requires_approval = True

    # 7. Dynamic code flags
    added_flags = sorted(set(new_entry.dynamic_code_flags) - set(old_entry.dynamic_code_flags))
    for flag in added_flags:
        flag_sev = classify_dynamic_flag(flag)
        overall_sev = max_severity(overall_sev, flag_sev)
        requires_approval = True

    if not deltas and not added_flags:
        return None

    transitive_escalation = (not new_entry.direct) and overall_sev in {"HIGH", "CRITICAL"}

    return PackageDiff(
        package_name=pkg_name,
        previous_version=prev_ver,
        new_version=new_ver,
        direct=new_entry.direct,
        severity=overall_sev,
        newly_requested_capabilities=deltas,
        new_dynamic_code_flags=added_flags,
        requires_approval=requires_approval,
        transitive_escalation=transitive_escalation,
    )


def diff_policies(old: Lockfile, new: Lockfile) -> DiffReport:
    """Compare old and new Lockfile objects and produce a DiffReport."""

    def unmatched(source: Lockfile, other: Lockfile) -> dict[str, list[str]]:
        by_name: dict[str, list[str]] = {}
        for key in source.packages.keys() - other.packages.keys():
            name, _ = _split_pkg_id(key)
            by_name.setdefault(name, []).append(key)
        return by_name

    removed = unmatched(old, new)
    added = unmatched(new, old)
    # Only a one-to-one replacement has an unambiguous prior version.
    upgrades = {
        keys[0]: removed[name][0]
        for name, keys in added.items()
        if len(keys) == 1 and len(removed.get(name, [])) == 1
    }
    upgraded_count = len(upgrades)
    removed_ids = sorted(old.packages.keys() - new.packages.keys() - set(upgrades.values()))
    added_ids = sorted(new.packages.keys() - old.packages.keys() - upgrades.keys())
    changes: list[PackageDiff] = []
    for new_id, new_entry in sorted(new.packages.items()):
        name, new_ver = _split_pkg_id(new_id)
        old_id = upgrades.get(new_id, new_id)
        prior = old.packages.get(old_id)
        old_ver = _split_pkg_id(old_id)[1] if prior else None
        if prior is None or (old_id != new_id and prior.approval.status == "approved"):
            prior = _empty_entry(new_entry.direct)
        diff = _compare_entries(name, old_ver, new_ver, prior, new_entry)
        if diff is not None:
            changes.append(diff)

    overall_max: Severity = "NONE"
    unapproved = 0
    for ch in changes:
        overall_max = max_severity(overall_max, ch.severity)
        if ch.requires_approval:
            unapproved += 1

    now = datetime.now(UTC)
    now_utc = now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"

    return DiffReport(
        generated_at_utc=now_utc,
        has_blocking_jumps=unapproved > 0,
        max_severity=overall_max,
        summary=DiffSummary(
            added_packages=len(added_ids),
            removed_packages=len(removed_ids),
            upgraded_packages=upgraded_count,
            unapproved_jumps=unapproved,
        ),
        added=sorted(added_ids),
        removed=sorted(removed_ids),
        changes=changes,
    )


def format_diff_text(report: DiffReport) -> str:
    """Format a DiffReport into concise human-readable terminal output."""
    lines = [
        f"CapGuard Diff: max_severity={report.max_severity} "
        f"blocking_jumps={report.summary.unapproved_jumps} "
        f"(added={report.summary.added_packages}, "
        f"removed={report.summary.removed_packages}, "
        f"upgraded={report.summary.upgraded_packages})"
    ]
    for ch in report.changes:
        ver_str = (
            f"{ch.previous_version} -> {ch.new_version}"
            if ch.previous_version
            else f"new ({ch.new_version})"
        )
        esc = " [TRANSITIVE ESCALATION]" if ch.transitive_escalation else ""
        lines.append(f"  - {ch.package_name} ({ver_str}): {ch.severity}{esc}")
        for delta in ch.newly_requested_capabilities:
            vals = ", ".join(delta.added_values)
            lines.append(f"      + {delta.action}: {vals} [{delta.severity}]")
        if ch.new_dynamic_code_flags:
            lines.append(f"      + dynamic_code_flags: {', '.join(ch.new_dynamic_code_flags)}")
    return "\n".join(lines)


def serialize_diff_json(report: DiffReport) -> dict[str, Any]:
    return report.model_dump(mode="json")
