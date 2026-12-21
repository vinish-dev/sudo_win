"""FastAPI REST & SSE routes for the CapGuard local dashboard (SCHEMA_SPEC.md Section 6)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict

from capguard.policy import (
    ApprovalAction,
    ApprovalError,
    CriticalConfirmationError,
    PackageEntry,
    SchemaValidationError,
    WildcardApprovalError,
    approve_rule,
    diff_policies,
    parse_lockfile,
)
from capguard.sandbox.probe import probe_host
from capguard.scan_lock import build_lockfile
from capguard.scanner import scan_project
from capguard.store.jsonl_store import read_events
from capguard.ui.security import error_response, validate_session_token


class ApproveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    package_id: str
    action: ApprovalAction
    target: str
    reason: str = ""
    approved_by_note: str | None = "Approved via local dashboard"
    confirm_critical: bool = False


def _compute_badges(entry: PackageEntry) -> list[str]:
    caps = entry.capabilities
    badges: list[str] = []
    if caps.fs_read or caps.fs_write:
        badges.append("FS")
    if caps.network.enabled:
        badges.append("NET")
    if caps.env_read.allow:
        badges.append("ENV")
    if caps.subprocess.enabled:
        badges.append("EXEC")
    if entry.install_scripts_detected:
        badges.append("INSTALL")
    if entry.dynamic_code_flags:
        badges.append("DYN")
    return badges or ["NONE"]


def _serialize_package(pkg_id: str, entry: PackageEntry) -> dict[str, Any]:
    return {
        "id": pkg_id,
        "direct": entry.direct,
        "badges": _compute_badges(entry),
        "dynamic_code_flags": list(entry.dynamic_code_flags),
        "install_scripts_detected": list(entry.install_scripts_detected),
        "source": entry.source.model_dump(mode="json"),
        "capabilities": entry.capabilities.model_dump(mode="json"),
        "approval": entry.approval.model_dump(mode="json"),
    }


def _sandbox_posture() -> dict[str, Any]:
    info = probe_host()
    if info.landlock_available and info.landlock_abi is not None:
        label = f"Linux Landlock: Active (ABI v{info.landlock_abi})"
    else:
        label = "App-Layer Only (Kernel Wall Unavailable)"
    return {
        "os": info.os_name.lower(),
        "landlock_active": info.landlock_available,
        "landlock_abi": info.landlock_abi,
        "label": label,
    }


def build_router(
    *,
    workspace_root: Path,
    lock_path: Path,
    log_path: Path,
    session_token: str,
) -> APIRouter:
    router = APIRouter(prefix="/api")

    @router.get("/status")
    def get_status() -> dict[str, Any]:
        events = read_events(log_path)
        return {
            "sandbox_posture": _sandbox_posture(),
            "lockfile_exists": lock_path.is_file(),
            "event_count": len(events),
        }

    @router.get("/packages")
    def get_packages() -> Any:
        posture = _sandbox_posture()
        if not lock_path.is_file():
            return {
                "schema_version": "1.0",
                "sandbox_posture": posture,
                "packages": [],
            }
        try:
            lockfile = parse_lockfile(lock_path.read_text(encoding="utf-8"))
        except SchemaValidationError as exc:
            return error_response(500, "SCHEMA_VALIDATION_ERROR", str(exc))

        return {
            "schema_version": lockfile.schema_version,
            "sandbox_posture": posture,
            "packages": [
                _serialize_package(pkg_id, entry)
                for pkg_id, entry in sorted(lockfile.packages.items())
            ],
        }

    @router.get("/diffs")
    def get_diffs() -> Any:
        if not lock_path.is_file():
            return {
                "schema_version": "1.0",
                "generated_at_utc": "",
                "has_blocking_jumps": False,
                "max_severity": "NONE",
                "summary": {
                    "added_packages": 0,
                    "removed_packages": 0,
                    "upgraded_packages": 0,
                    "unapproved_jumps": 0,
                },
                "added": [],
                "removed": [],
                "changes": [],
            }
        try:
            old_lock = parse_lockfile(lock_path.read_text(encoding="utf-8"))
        except SchemaValidationError as exc:
            return error_response(500, "SCHEMA_VALIDATION_ERROR", str(exc))

        discovered = scan_project(workspace_root)
        new_lock = build_lockfile(workspace_root, discovered)
        report = diff_policies(old_lock, new_lock)
        return report.model_dump(mode="json")

    @router.get("/alerts")
    async def get_alerts(
        request: Request,
        since: str | None = None,
        limit: int = Query(default=100, ge=1, le=500),
        decision: str | None = None,
        package: str | None = None,
        once: bool = False,
    ) -> Any:
        def _filtered_events(since_ts: str | None) -> list[dict[str, Any]]:
            all_events = read_events(log_path)
            filtered: list[dict[str, Any]] = []
            for ev in all_events:
                if since_ts and ev.get("timestamp_utc", "") <= since_ts:
                    continue
                if decision and ev.get("decision") != decision:
                    continue
                if package and ev.get("package") != package:
                    continue
                filtered.append(ev)
            return filtered[-limit:]

        accept = (request.headers.get("accept") or "").lower()
        if "text/event-stream" in accept:
            async def event_stream() -> AsyncIterator[str]:
                cursor = since
                initial = _filtered_events(cursor)
                for ev in initial:
                    cursor = ev.get("timestamp_utc", cursor)
                    yield f"event: alert\nid: {ev.get('event_id', '')}\ndata: {json.dumps(ev)}\n\n"
                if once:
                    return
                try:
                    while (
                        not getattr(request.app.state, "shutting_down", False)
                        and not await request.is_disconnected()
                    ):
                        await asyncio.sleep(0.5)
                        new_events = _filtered_events(cursor)
                        for ev in new_events:
                            cursor = ev.get("timestamp_utc", cursor)
                            payload = json.dumps(ev)
                            yield (
                                f"event: alert\nid: {ev.get('event_id', '')}\ndata: {payload}\n\n"
                            )
                except asyncio.CancelledError:
                    return

            return StreamingResponse(event_stream(), media_type="text/event-stream")

        events = _filtered_events(since)
        next_since = events[-1]["timestamp_utc"] if events else since
        return {"events": events, "next_since": next_since}

    @router.post("/approve")
    def post_approve(request: Request, body: ApproveRequest) -> Any:
        token_err = validate_session_token(request, session_token)
        if token_err is not None:
            return token_err

        if not body.reason.strip():
            return error_response(
                400,
                "ERR_CRITICAL_CONFIRM_REQUIRED",
                "A non-empty reason is required for scoped approvals.",
            )

        try:
            updated, _warn = approve_rule(
                lock_path,
                body.package_id,
                body.action,
                body.target,
                reason=body.reason.strip(),
                approved_by_note=body.approved_by_note,
                confirm_critical=body.confirm_critical,
                workspace_root=workspace_root,
            )
        except WildcardApprovalError as exc:
            return error_response(403, "WILDCARD_GRANT_FORBIDDEN", str(exc))
        except CriticalConfirmationError as exc:
            return error_response(400, "ERR_CRITICAL_CONFIRM_REQUIRED", str(exc))
        except ApprovalError as exc:
            return error_response(409, "LOCKFILE_VERSION_CONFLICT", str(exc))

        return _serialize_package(body.package_id, updated)

    return router
