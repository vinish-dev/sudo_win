"""Process-wide Landlock ceiling builder and fail-closed enforcer."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

from capguard.policy.models import Lockfile
from capguard.sandbox.landlock_linux import (
    FS_READ_ONLY,
    LANDLOCK_ACCESS_NET_CONNECT_TCP,
    LandlockError,
    add_net_port_rule,
    add_path_rule,
    apply_no_new_privs,
    create_ruleset,
    handled_fs_mask_for_abi,
    restrict_self,
)
from capguard.sandbox.probe import probe_landlock_abi


@dataclass(frozen=True)
class LandlockSpec:
    read_paths: list[Path]
    write_paths: list[Path]
    tcp_connect_ports: list[int]
    tcp_bind_ports: list[int]


@dataclass(frozen=True)
class SandboxPosture:
    landlock_active: bool
    abi: int | None
    posture: str
    reason: str


def _is_protected_capguard_path(candidate: Path, workspace_root: Path) -> bool:
    """Return True if candidate targets capguard-lock.json or .capguard/."""
    resolved = candidate.resolve()
    ws = workspace_root.resolve()
    lock_file = (ws / "capguard-lock.json").resolve()
    capguard_dir = (ws / ".capguard").resolve()
    if resolved == lock_file or resolved.name == "capguard-lock.json":
        return True
    try:
        return os.path.commonpath([str(resolved), str(capguard_dir)]) == str(capguard_dir)
    except ValueError:
        return False


def _resolve_policy_fs_path(raw: str, workspace_root: Path) -> Path | None:
    if "*" in raw or raw == "/":
        return None
    if raw.startswith("./"):
        return (workspace_root / raw[2:]).resolve()
    return Path(raw).expanduser().resolve()


def _parse_tcp_ports(allow_hosts: list[str]) -> set[int]:
    ports: set[int] = set()
    for item in allow_hosts:
        if ":" in item:
            _, port_str = item.rsplit(":", 1)
            if port_str.isdigit():
                ports.add(int(port_str))
        else:
            ports.update({80, 443})
    return ports


def build_process_ceiling(
    policy: Lockfile,
    workspace_root: Path,
    *,
    extra_read_paths: list[Path] | None = None,
) -> LandlockSpec:
    """Compute the process-wide union ceiling from policy + runtime read-only minimums."""
    ws = workspace_root.resolve()
    read_set: set[Path] = {ws}
    write_set: set[Path] = set()
    if (ws / "tmp").is_dir():
        write_set.add((ws / "tmp").resolve())
    tcp_connect_ports: set[int] = set()

    # Runtime interpreter, stdlib, and system read-only minimums
    for sys_root in (
        Path(sys.prefix),
        Path(sys.base_prefix),
        Path(sys.exec_prefix),
        Path(sys.executable).resolve().parent.parent,
    ):
        if sys_root.exists():
            read_set.add(sys_root.resolve())

    for linux_sys in (
        Path("/usr"),
        Path("/lib"),
        Path("/lib64"),
        Path("/bin"),
        Path("/etc/ssl"),
        Path("/etc/pki"),
        Path("/etc/ld.so.cache"),
        Path("/etc/localtime"),
        Path("/etc/resolv.conf"),
        Path("/etc/hosts"),
        Path("/dev/null"),
        Path("/dev/urandom"),
        Path("/proc/self"),
    ):
        if linux_sys.exists():
            read_set.add(linux_sys)

    if extra_read_paths:
        for p in extra_read_paths:
            if p.exists():
                read_set.add(p.resolve())

    # Union of policy-approved capabilities
    for entry in policy.packages.values():
        if entry.approval.status == "blocked":
            continue
        caps = entry.capabilities
        for raw_read in caps.fs_read:
            resolved = _resolve_policy_fs_path(raw_read, ws)
            if resolved is not None and resolved.exists():
                read_set.add(resolved)
        for raw_write in caps.fs_write:
            resolved = _resolve_policy_fs_path(raw_write, ws)
            if resolved is not None and resolved.exists():
                if not _is_protected_capguard_path(resolved, ws):
                    write_set.add(resolved)
        if caps.network.enabled:
            tcp_connect_ports.update(_parse_tcp_ports(caps.network.allow_hosts))

    return LandlockSpec(
        read_paths=sorted(read_set),
        write_paths=sorted(write_set),
        tcp_connect_ports=sorted(tcp_connect_ports),
        tcp_bind_ports=[],
    )


def apply_sandbox(
    spec: LandlockSpec,
    *,
    strict_os: bool = False,
    enforce_existing_paths: bool = False,
) -> SandboxPosture:
    """Probe Landlock ABI and enforce spec on the current process (zero silent fallback)."""
    abi, reason = probe_landlock_abi()
    if abi is None or abi < 1:
        if strict_os:
            raise LandlockError(f"Landlock unavailable under --strict-os: {reason}")
        return SandboxPosture(
            landlock_active=False,
            abi=None,
            posture="app_layer_only",
            reason=reason,
        )

    apply_no_new_privs()
    ruleset_fd = create_ruleset(abi, handle_net=True, handle_scope=False)
    try:
        for path in spec.read_paths:
            if not path.exists() and not enforce_existing_paths:
                continue
            add_path_rule(ruleset_fd, path, FS_READ_ONLY, abi)

        write_mask = handled_fs_mask_for_abi(abi)
        for path in spec.write_paths:
            if not path.exists() and not enforce_existing_paths:
                continue
            add_path_rule(ruleset_fd, path, write_mask, abi)

        if abi >= 4:
            for port in spec.tcp_connect_ports:
                add_net_port_rule(ruleset_fd, port, LANDLOCK_ACCESS_NET_CONNECT_TCP, abi)

        restrict_self(ruleset_fd)
    finally:
        os.close(ruleset_fd)

    return SandboxPosture(
        landlock_active=True,
        abi=abi,
        posture=f"landlock_abi_v{abi}",
        reason=f"ABI v{abi}",
    )
