"""Target-process sitecustomize bootstrapper installed before user code loads."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from capguard.policy.models import SchemaValidationError, parse_lockfile
from capguard.store.jsonl_store import JsonlEventEmitter
from capguard.watchdog.hook import RunMode, install_hooks


def bootstrap_from_env() -> None:
    """Load lockfile, attach emitter, and install watchdog hooks from CAPGUARD_* env vars."""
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
    try:
        emitter = JsonlEventEmitter.from_env("CAPGUARD_LOG_FD")
    except (OSError, ValueError):
        emitter = None
    if emitter is None:
        # sitecustomize must terminate startup rather than return without hooks.
        print("capguard: audit log unavailable", file=sys.stderr)
        sys.exit(1)

    install_hooks(policy=policy, mode=mode, workspace_root=ws_root, emitter=emitter)
