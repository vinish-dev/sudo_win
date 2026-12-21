"""Append-only JSONL event writer via pre-opened inheritable FD (SCHEMA_SPEC.md Section 4)."""

from __future__ import annotations

import json
import os
import sys
import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

EventMode = Literal["learn", "warn", "enforce", "kernel"]
EventLayer = Literal["watchdog", "landlock", "scanner", "installer"]
EventAction = Literal[
    "fs_read",
    "fs_write",
    "env_read",
    "network_connect",
    "subprocess_exec",
    "install_script",
]
EventDecision = Literal["allow", "warn", "block"]


@dataclass(frozen=True)
class StackFrame:
    file: str
    line: int
    function: str


@dataclass(frozen=True)
class AuditEvent:
    event_id: str
    timestamp_utc: str
    mode: EventMode
    layer: EventLayer
    package: str
    action: EventAction
    target: str
    decision: EventDecision
    stack_summary: list[StackFrame]
    rule_matched: str | None

    @classmethod
    def create(
        cls,
        *,
        mode: EventMode,
        layer: EventLayer,
        package: str,
        action: EventAction,
        target: str,
        decision: EventDecision,
        stack_summary: list[StackFrame] | None = None,
        rule_matched: str | None = None,
    ) -> AuditEvent:
        now = datetime.now(UTC)
        ts = now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"
        frames = list((stack_summary or [])[:10])
        return cls(
            event_id=str(uuid.uuid4()),
            timestamp_utc=ts,
            mode=mode,
            layer=layer,
            package=package,
            action=action,
            target=target,
            decision=decision,
            stack_summary=frames,
            rule_matched=rule_matched,
        )

    def to_json_line(self) -> str:
        payload = asdict(self)
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n"


def open_log_fd(log_path: Path) -> int:
    """Open log_path with O_WRONLY | O_APPEND | O_CREAT (0600) and mark inheritable."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
    fd = os.open(str(log_path), flags, 0o600)
    os.set_inheritable(fd, True)
    return fd


class JsonlEventEmitter:
    """Writes single-line UTF-8 AuditEvents to a pre-opened append-only FD."""

    def __init__(self, fd: int, *, close_on_exit: bool = False) -> None:
        self._fd = fd
        self._close_on_exit = close_on_exit

    @classmethod
    def from_env(cls, env_var: str = "CAPGUARD_LOG_FD") -> JsonlEventEmitter | None:
        if os.name == "nt":
            log_path_raw = os.environ.get("CAPGUARD_LOG_PATH")
            if log_path_raw:
                fd = open_log_fd(Path(log_path_raw))
                return cls(fd, close_on_exit=True)
        raw = os.environ.get(env_var)
        if not raw:
            return None
        try:
            fd = int(raw)
        except ValueError:
            return None
        return cls(fd, close_on_exit=False)

    def emit(self, event: AuditEvent) -> None:
        data = event.to_json_line().encode("utf-8")
        try:
            written = 0
            while written < len(data):
                n = os.write(self._fd, data[written:])
                if n <= 0:
                    break
                written += n
            if hasattr(os, "fsync"):
                try:
                    os.fsync(self._fd)
                except OSError:
                    pass
        except OSError as exc:
            print(f"capguard: failed to write audit event: {exc}", file=sys.stderr)

    def close(self) -> None:
        if self._close_on_exit and self._fd >= 0:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = -1


def read_events(log_path: Path) -> list[dict]:
    """Read parsed JSONL event dicts from log_path."""
    if not log_path.exists():
        return []
    events: list[dict] = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            events.append(json.loads(stripped))
        except json.JSONDecodeError:
            continue
    return events
