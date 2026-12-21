"""Runtime sys.addaudithook watchdog and stack-frame package attribution."""

from capguard.watchdog.attribution import (
    Attribution,
    PackageResolver,
    extract_stack_summary,
    resolve_caller,
)
from capguard.watchdog.hook import RunMode, install_hooks

__all__ = [
    "Attribution",
    "PackageResolver",
    "RunMode",
    "extract_stack_summary",
    "install_hooks",
    "resolve_caller",
]
