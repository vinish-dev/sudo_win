"""Convert static scanner results into validated policy snapshots."""

from datetime import UTC, datetime
from pathlib import Path

from capguard.policy import (
    ApprovalInfo,
    Capabilities,
    EnvReadCapability,
    Lockfile,
    NetworkCapability,
    PackageEntry,
    SourceInfo,
    SubprocessCapability,
    compute_project_root_hash,
    normalize_posix_path,
)
from capguard.scanner import DiscoveredPackage


def _utc_now_ms() -> str:
    now = datetime.now(UTC)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def build_lockfile(
    root: Path,
    discovered: dict[str, DiscoveredPackage],
) -> Lockfile:
    packages: dict[str, PackageEntry] = {}
    for pkg_id, pkg in discovered.items():
        raw = pkg.capabilities
        fs_read = sorted({normalize_posix_path(p) for p in raw.fs_read if p not in {"*", "/"}})
        fs_write = sorted({normalize_posix_path(p) for p in raw.fs_write if p not in {"*", "/"}})
        env_allow = sorted({k for k in raw.env_read_keys if k != "*"})
        net_hosts = (
            sorted({h for h in raw.network_hosts if h != "*"}) if raw.network_enabled else []
        )
        sub_exes = (
            sorted({e for e in raw.subprocess_executables if e != "*"})
            if raw.subprocess_enabled
            else []
        )

        packages[pkg_id] = PackageEntry(
            direct=pkg.direct,
            source=SourceInfo(
                registry=pkg.registry,
                resolved_url=pkg.resolved_url,
                integrity_hash=pkg.integrity_hash,
            ),
            install_scripts_detected=sorted(raw.install_scripts_detected),
            dynamic_code_flags=sorted(raw.dynamic_code_flags),
            capabilities=Capabilities(
                fs_read=fs_read,
                fs_write=fs_write,
                env_read=EnvReadCapability(allow=env_allow, deny_sensitive=True),
                network=NetworkCapability(enabled=raw.network_enabled, allow_hosts=net_hosts),
                subprocess=SubprocessCapability(
                    enabled=raw.subprocess_enabled,
                    allow_executables=sub_exes,
                ),
            ),
            approval=ApprovalInfo(
                status="auto-baseline",
                approved_at=None,
                approved_by_note=None,
                reason="Baseline capability scan",
            ),
        )

    return Lockfile(
        schema_version="1.0",
        generated_at_utc=_utc_now_ms(),
        ecosystem="python",
        project_root_hash=compute_project_root_hash(root),
        packages=packages,
    )
