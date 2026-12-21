"""Host OS, LSM, and Linux Landlock ABI probing."""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

SYS_LANDLOCK_CREATE_RULESET = 444
LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
DEFAULT_LSM_PATH = Path("/sys/kernel/security/lsm")


@dataclass(frozen=True)
class HostProbe:
    os_name: str
    os_release: str
    arch: str
    python_version: str
    lsm_list: list[str]
    landlock_available: bool
    landlock_abi: int | None
    landlock_reason: str


def read_active_lsm(lsm_path: Path = DEFAULT_LSM_PATH) -> list[str]:
    """Read active Linux Security Modules from /sys/kernel/security/lsm."""
    try:
        raw = lsm_path.read_text(encoding="utf-8").strip()
    except OSError:
        return []
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


def probe_landlock_abi() -> tuple[int | None, str]:
    """Probe the running Linux kernel's Landlock ABI version via syscall(444, ...).

    Returns (abi_version, reason). Never raises on unsupported kernels or platforms.
    """
    if not sys.platform.startswith("linux"):
        return None, f"unavailable on {platform.system()}"

    try:
        libc = ctypes.CDLL(None, use_errno=True)
        syscall_fn = libc.syscall
        syscall_fn.argtypes = [ctypes.c_long, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
        syscall_fn.restype = ctypes.c_long
    except (AttributeError, OSError) as exc:
        return None, f"unavailable (libc syscall lookup failed: {exc})"

    ctypes.set_errno(0)
    abi = int(syscall_fn(SYS_LANDLOCK_CREATE_RULESET, None, 0, LANDLOCK_CREATE_RULESET_VERSION))
    if abi >= 1:
        return abi, f"ABI v{abi}"

    err = ctypes.get_errno()
    if err in (errno.ENOSYS, errno.EOPNOTSUPP):
        return None, f"unavailable (kernel returned {os.strerror(err)})"
    if err:
        return None, f"unavailable (errno {err}: {os.strerror(err)})"
    return None, "unavailable"


def probe_host(
    *,
    lsm_path: Path = DEFAULT_LSM_PATH,
    abi_prober: Callable[[], tuple[int | None, str]] = probe_landlock_abi,
) -> HostProbe:
    """Collect host OS, architecture, Python version, LSMs, and Landlock ABI status."""
    os_name = platform.system()
    os_release = platform.release()
    arch = platform.machine() or "unknown"
    python_version = platform.python_version()

    is_linux = sys.platform.startswith("linux")
    lsm_list = read_active_lsm(lsm_path) if is_linux else []
    abi, reason = abi_prober()

    return HostProbe(
        os_name=os_name,
        os_release=os_release,
        arch=arch,
        python_version=python_version,
        lsm_list=lsm_list,
        landlock_available=abi is not None and abi >= 1,
        landlock_abi=abi,
        landlock_reason=reason,
    )
