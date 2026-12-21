"""PEP 578 sys.addaudithook runtime enforcement with log-before-abort (POLICY_RULES.md)."""

from __future__ import annotations

import fnmatch
import os
import sys
import sysconfig
import threading
import traceback
from pathlib import Path
from typing import Any, Literal

from capguard.policy.models import Lockfile
from capguard.policy.rules import SENSITIVE_ENV_RE, classify_fs_target
from capguard.policy.serializer import normalize_posix_path
from capguard.store.jsonl_store import AuditEvent, EventAction, JsonlEventEmitter
from capguard.watchdog.attribution import (
    Attribution,
    PackageResolver,
    extract_stack_summary,
    resolve_caller,
)

RunMode = Literal["learn", "warn", "enforce"]

_GUARD = threading.local()
_HOOK_INSTALLED = False


def _is_guarded() -> bool:
    return bool(getattr(_GUARD, "active", False))


def _enter_guard() -> None:
    _GUARD.active = True


def _exit_guard() -> None:
    _GUARD.active = False


def _to_workspace_relative(real_path: str, workspace_root: Path) -> str:
    ws_resolved = str(workspace_root.resolve())
    try:
        if os.path.commonpath([os.path.normcase(real_path), os.path.normcase(ws_resolved)]) == (
            os.path.normcase(ws_resolved)
        ):
            rel = os.path.relpath(real_path, ws_resolved)
            return normalize_posix_path(rel)
    except ValueError:
        pass
    return real_path.replace("\\", "/")


def _is_noise_read(
    real_path: str, caller: Attribution, raw_frames: list[traceback.FrameSummary]
) -> bool:
    if classify_fs_target(real_path, is_write=False) == "CRITICAL":
        return False

    if raw_frames and "importlib._bootstrap" in raw_frames[-1].filename:
        if real_path.lower().endswith((".py", ".pyc", ".pyd", ".so", ".pth")):
            return True

    norm = os.path.normcase(os.path.abspath(real_path))
    noise_roots = [
        sys.prefix,
        sys.base_prefix,
        sysconfig.get_path("stdlib") or "",
        sysconfig.get_path("platstdlib") or "",
    ]
    for root in noise_roots:
        if root:
            root_norm = os.path.normcase(os.path.abspath(root))
            try:
                if os.path.commonpath([norm, root_norm]) == root_norm:
                    return True
            except ValueError:
                pass

    posix = real_path.replace("\\", "/").lower()
    if any(
        marker in posix
        for marker in (
            "/etc/ssl/certs",
            "/etc/pki/tls/certs",
            "certifi/cacert.pem",
            "/usr/share/zoneinfo",
            "/usr/share/locale",
            "/etc/localtime",
        )
    ):
        return True

    if caller.kind == "package" and caller.package_id:
        pkg_name = caller.package_id.split("@", 1)[0].replace("-", "_")
        if f"site-packages/{pkg_name}/" in posix or ".dist-info/" in posix:
            return True
    return False


def _match_fs_rule(
    norm_target: str, real_target: str, allowed_patterns: list[str], ws: Path
) -> str | None:
    ws_resolved = ws.resolve()
    for pattern in allowed_patterns:
        if pattern in {"*", "/"}:
            continue
        # Resolve the requested path only. Following links in the stored grant
        # would let a replacement link redirect permission to another file.
        expanded = os.path.abspath(ws_resolved / pattern)
        expanded_posix = expanded.replace("\\", "/")
        real_posix = real_target.replace("\\", "/")
        if norm_target == pattern or real_posix == expanded_posix:
            return pattern
        if fnmatch.fnmatch(norm_target, pattern) or fnmatch.fnmatch(real_posix, expanded_posix):
            return pattern
    return None


def _match_network_rule(target: str, allow_hosts: list[str]) -> str | None:
    if not allow_hosts:
        return "*enabled*"
    host_only = target.split(":", 1)[0]
    for pattern in allow_hosts:
        if target == pattern or host_only == pattern or fnmatch.fnmatch(target, pattern):
            return pattern
    return None


def _match_subprocess_rule(target: str, allow_executables: list[str]) -> str | None:
    if not allow_executables:
        return "*enabled*"
    base = os.path.basename(target)
    for pattern in allow_executables:
        if target == pattern or base == pattern:
            return pattern
    return None


def _evaluate_and_enforce(
    *,
    policy: Lockfile,
    mode: RunMode,
    workspace_root: Path,
    resolver: PackageResolver,
    emitter: JsonlEventEmitter | None,
    action: EventAction,
    target: str,
    raw_frames: list[traceback.FrameSummary],
    real_target: str | None = None,
) -> None:
    caller = resolve_caller(raw_frames, workspace_root, resolver)

    if action == "fs_read" and real_target and _is_noise_read(real_target, caller, raw_frames):
        return

    if (
        action == "fs_write"
        and real_target
        and raw_frames
        and "importlib._bootstrap" in raw_frames[-1].filename
        and "__pycache__" in real_target
        and ".pyc" in real_target
    ):
        return

    if caller.kind == "app":
        return

    rule_matched: str | None = None
    allowed = False

    if caller.kind == "package" and caller.package_id and caller.package_id in policy.packages:
        entry = policy.packages[caller.package_id]
        if entry.approval.status != "blocked":
            caps = entry.capabilities
            if action == "fs_read":
                matched = _match_fs_rule(
                    target, real_target or target, caps.fs_read, workspace_root
                )
                if matched:
                    allowed = True
                    rule_matched = f"pkg:{caller.package_id}:fs_read:{matched}"
            elif action == "fs_write":
                matched = _match_fs_rule(
                    target, real_target or target, caps.fs_write, workspace_root
                )
                if matched:
                    allowed = True
                    rule_matched = f"pkg:{caller.package_id}:fs_write:{matched}"
            elif action == "env_read":
                if target in caps.env_read.allow:
                    allowed = True
                    rule_matched = f"pkg:{caller.package_id}:env_read:{target}"
                elif not caps.env_read.deny_sensitive or not SENSITIVE_ENV_RE.search(target):
                    allowed = True
                    rule_matched = f"pkg:{caller.package_id}:env_read:non_sensitive"
            elif action == "network_connect" and caps.network.enabled:
                matched = _match_network_rule(target, caps.network.allow_hosts)
                if matched:
                    allowed = True
                    rule_matched = f"pkg:{caller.package_id}:network:{matched}"
            elif action == "subprocess_exec" and caps.subprocess.enabled:
                matched = _match_subprocess_rule(target, caps.subprocess.allow_executables)
                if matched:
                    allowed = True
                    rule_matched = f"pkg:{caller.package_id}:subprocess:{matched}"

    if allowed:
        return

    pkg_label = (
        caller.package_id
        if caller.kind == "package" and caller.package_id
        else ("__app__" if caller.kind == "app" else "__unknown__")
    )
    stack_summary = extract_stack_summary(raw_frames, max_depth=10)

    if mode == "learn":
        if emitter is not None:
            emitter.emit(
                AuditEvent.create(
                    mode="learn",
                    layer="watchdog",
                    package=pkg_label,
                    action=action,
                    target=target,
                    decision="allow",
                    stack_summary=stack_summary,
                    rule_matched=rule_matched,
                )
            )
        return

    if mode == "warn":
        if emitter is not None:
            emitter.emit(
                AuditEvent.create(
                    mode="warn",
                    layer="watchdog",
                    package=pkg_label,
                    action=action,
                    target=target,
                    decision="warn",
                    stack_summary=stack_summary,
                    rule_matched=None,
                )
            )
        print(
            f"capguard [WARN]: {pkg_label} attempted {action} on {target!r}",
            file=sys.stderr,
        )
        return

    # Enforce mode: ALWAYS flush event BEFORE raising PermissionError
    if emitter is not None:
        emitter.emit(
            AuditEvent.create(
                mode="enforce",
                layer="watchdog",
                package=pkg_label,
                action=action,
                target=target,
                decision="block",
                stack_summary=stack_summary,
                rule_matched=None,
            )
        )
    print(
        f"capguard [BLOCK]: {pkg_label} denied {action} on {target!r}",
        file=sys.stderr,
    )
    raise PermissionError(f"CapGuard blocked {pkg_label} from {action} on {target!r}")


def _extract_connect_target(address: Any) -> str | None:
    if isinstance(address, tuple) and len(address) >= 2:
        host, port = address[0], address[1]
        if isinstance(host, str) and isinstance(port, int):
            return f"{host}:{port}"
    return None


def install_hooks(
    policy: Lockfile,
    mode: RunMode,
    workspace_root: Path,
    emitter: JsonlEventEmitter | None,
    *,
    resolver: PackageResolver | None = None,
) -> None:
    """Install sys.addaudithook and env_read wrappers before user code executes."""
    global _HOOK_INSTALLED
    if _HOOK_INSTALLED:
        return

    pkg_resolver = resolver or PackageResolver()
    ws_resolved = workspace_root.resolve()

    def audit_hook(event_name: str, args: tuple[Any, ...]) -> None:
        if _is_guarded():
            return
        _enter_guard()
        try:
            if event_name == "open" and len(args) >= 2:
                raw_path, mode_arg = args[0], args[1]
                if not isinstance(raw_path, (str, bytes, os.PathLike)):
                    return
                path_str = os.fsdecode(raw_path)
                real_path = os.path.realpath(path_str)
                norm_target = _to_workspace_relative(real_path, ws_resolved)
                is_write = False
                if isinstance(mode_arg, str):
                    is_write = any(ch in mode_arg for ch in ("w", "a", "x", "+"))
                elif len(args) >= 3 and isinstance(args[2], int):
                    flags = args[2]
                    is_write = bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT))
                action: EventAction = "fs_write" if is_write else "fs_read"
                frames = traceback.extract_stack()[:-1]
                _evaluate_and_enforce(
                    policy=policy,
                    mode=mode,
                    workspace_root=ws_resolved,
                    resolver=pkg_resolver,
                    emitter=emitter,
                    action=action,
                    target=norm_target,
                    raw_frames=frames,
                    real_target=real_path,
                )
            elif event_name == "socket.connect" and len(args) >= 2:
                target = _extract_connect_target(args[1])
                if target:
                    frames = traceback.extract_stack()[:-1]
                    _evaluate_and_enforce(
                        policy=policy,
                        mode=mode,
                        workspace_root=ws_resolved,
                        resolver=pkg_resolver,
                        emitter=emitter,
                        action="network_connect",
                        target=target,
                        raw_frames=frames,
                    )
            elif event_name == "socket.getaddrinfo" and len(args) >= 1:
                host = args[0]
                port = args[1] if len(args) > 1 else None
                if isinstance(host, (str, bytes)):
                    host_str = (
                        host.decode("utf-8", errors="replace") if isinstance(host, bytes) else host
                    )
                    target = (
                        f"{host_str}:{port}" if isinstance(port, int) and port > 0 else host_str
                    )
                    frames = traceback.extract_stack()[:-1]
                    _evaluate_and_enforce(
                        policy=policy,
                        mode=mode,
                        workspace_root=ws_resolved,
                        resolver=pkg_resolver,
                        emitter=emitter,
                        action="network_connect",
                        target=target,
                        raw_frames=frames,
                    )
            elif event_name == "subprocess.Popen" and len(args) >= 1:
                exe = args[0]
                target = (
                    os.fsdecode(exe) if isinstance(exe, (str, bytes, os.PathLike)) else str(exe)
                )
                frames = traceback.extract_stack()[:-1]
                _evaluate_and_enforce(
                    policy=policy,
                    mode=mode,
                    workspace_root=ws_resolved,
                    resolver=pkg_resolver,
                    emitter=emitter,
                    action="subprocess_exec",
                    target=target,
                    raw_frames=frames,
                )
            elif event_name in {"os.system", "os.posix_spawn", "os.spawn"} and len(args) >= 1:
                cmd = args[0]
                target = (
                    os.fsdecode(cmd) if isinstance(cmd, (str, bytes, os.PathLike)) else str(cmd)
                )
                frames = traceback.extract_stack()[:-1]
                _evaluate_and_enforce(
                    policy=policy,
                    mode=mode,
                    workspace_root=ws_resolved,
                    resolver=pkg_resolver,
                    emitter=emitter,
                    action="subprocess_exec",
                    target=target,
                    raw_frames=frames,
                )
        finally:
            _exit_guard()

    # Wrap os.getenv and os.environ.__getitem__ / get so env_read is attributed (key name only!)
    orig_getenv = os.getenv
    environ_cls = type(os.environ)
    orig_getitem = environ_cls.__getitem__
    orig_get = environ_cls.get

    def _check_env(key: Any) -> None:
        if _is_guarded() or not isinstance(key, str):
            return
        _enter_guard()
        try:
            frames = traceback.extract_stack()[:-2]
            if frames and not SENSITIVE_ENV_RE.search(key):
                inner_norm = os.path.normcase(os.path.abspath(frames[-1].filename))
                if pkg_resolver.is_stdlib(inner_norm):
                    return
            _evaluate_and_enforce(
                policy=policy,
                mode=mode,
                workspace_root=ws_resolved,
                resolver=pkg_resolver,
                emitter=emitter,
                action="env_read",
                target=key,
                raw_frames=frames,
            )
        finally:
            _exit_guard()

    def guarded_getenv(key: str, default: str | None = None) -> str | None:
        _check_env(key)
        return orig_getenv(key, default)

    def guarded_getitem(self_env: Any, key: str) -> str:
        _check_env(key)
        return orig_getitem(self_env, key)

    def guarded_get(self_env: Any, key: str, default: Any = None) -> Any:
        _check_env(key)
        return orig_get(self_env, key, default)

    os.getenv = guarded_getenv
    environ_cls.__getitem__ = guarded_getitem  # type: ignore[method-assign]
    environ_cls.get = guarded_get  # type: ignore[method-assign]

    sys.addaudithook(audit_hook)
    _HOOK_INSTALLED = True
