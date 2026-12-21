"""Target-process sitecustomize bootstrapper installed before user code loads."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from capguard.policy.models import SchemaValidationError, parse_lockfile
from capguard.sandbox.landlock_linux import LandlockError
from capguard.sandbox.ruleset_builder import apply_sandbox, build_process_ceiling
from capguard.store.jsonl_store import JsonlEventEmitter
from capguard.watchdog.hook import RunMode, install_hooks


def bootstrap_from_env() -> None:
    """Load lockfile, enforce Landlock ceiling, and install watchdog hooks."""
    lockfile_raw = os.environ.get("CAPGUARD_LOCKFILE")
    if not lockfile_raw:
        return

    lock_path = Path(lockfile_raw)
    if not lock_path.is_file():
        print(f"capguard: lockfile not found: {lock_path}", file=sys.stderr)
        sys.exit(1)

    try:
        policy = parse_lockfile(lock_path.read_text(encoding="utf-8"))
    except SchemaValidationError as exc:
        print(f"capguard: invalid lockfile {lock_path}: {exc}", file=sys.stderr)
        sys.exit(1)

    raw_mode = os.environ.get("CAPGUARD_MODE", "enforce")
    mode: RunMode = raw_mode if raw_mode in {"learn", "warn", "enforce"} else "enforce"
    ws_root = Path(os.environ.get("CAPGUARD_WORKSPACE_ROOT", ".")).resolve()
    strict_os = os.environ.get("CAPGUARD_STRICT_OS") == "1"

    extra_pp = [
        Path(p)
        for p in os.environ.get("PYTHONPATH", "").split(os.pathsep)
        if p and Path(p).exists()
    ]

    try:
        spec = build_process_ceiling(policy, ws_root, extra_read_paths=extra_pp)
        apply_sandbox(spec, strict_os=strict_os)
    except LandlockError as exc:
        print(f"capguard: Landlock initialization failed: {exc}", file=sys.stderr)
        sys.exit(3)

    emitter = JsonlEventEmitter.from_env("CAPGUARD_LOG_FD")
    install_hooks(policy=policy, mode=mode, workspace_root=ws_root, emitter=emitter)
