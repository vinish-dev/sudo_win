"""Control-plane security middleware: Host, Origin, and X-CapGuard-Token checks."""

from __future__ import annotations

import hmac
import secrets
from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse


def generate_session_token() -> str:
    """Generate a 256-bit random hex session token."""
    return secrets.token_hex(32)


def error_response(
    status_code: int,
    error_code: str,
    message: str,
    details: dict[str, Any] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "error_code": error_code,
            "message": message,
            "details": details or {},
        },
    )


def validate_host_header(request: Request, port: int) -> JSONResponse | None:
    """Reject non-loopback Host headers (DNS-rebinding defense) with HTTP 403."""
    host = (request.headers.get("host") or "").strip().lower()
    allowed = {
        f"127.0.0.1:{port}",
        f"localhost:{port}",
        "127.0.0.1",
        "localhost",
    }
    if host not in allowed:
        return error_response(
            403,
            "FORBIDDEN_ORIGIN_OR_HOST",
            f"Invalid Host header: {host!r}",
        )
    return None


def validate_origin_header(request: Request, port: int) -> JSONResponse | None:
    """Reject cross-origin Origin headers on mutating or API requests with HTTP 403."""
    origin = (request.headers.get("origin") or "").strip().lower()
    if not origin:
        return None
    allowed = {
        f"http://127.0.0.1:{port}",
        f"http://localhost:{port}",
    }
    if origin not in allowed:
        return error_response(
            403,
            "FORBIDDEN_ORIGIN_OR_HOST",
            f"Invalid Origin header: {origin!r}",
        )
    return None


def validate_session_token(request: Request, expected_token: str) -> JSONResponse | None:
    """Verify X-CapGuard-Token in constant time; return HTTP 401 on failure."""
    provided = request.headers.get("x-capguard-token") or ""
    if not provided or not hmac.compare_digest(provided, expected_token):
        return error_response(
            401,
            "INVALID_SESSION_TOKEN",
            "Missing or invalid X-CapGuard-Token header.",
        )
    return None
