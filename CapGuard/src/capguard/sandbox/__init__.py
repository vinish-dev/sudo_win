"""Sandbox capability probing and Linux Landlock enforcement."""

from capguard.sandbox.landlock_linux import LandlockError
from capguard.sandbox.probe import HostProbe, probe_host, probe_landlock_abi, read_active_lsm
from capguard.sandbox.ruleset_builder import (
    LandlockSpec,
    SandboxPosture,
    apply_sandbox,
    build_process_ceiling,
)

__all__ = [
    "HostProbe",
    "LandlockError",
    "LandlockSpec",
    "SandboxPosture",
    "apply_sandbox",
    "build_process_ceiling",
    "probe_host",
    "probe_landlock_abi",
    "read_active_lsm",
]
