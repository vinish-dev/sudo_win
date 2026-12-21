"""Hardened loopback-only FastAPI server for CapGuard."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse

from capguard.ui.routes import build_router
from capguard.ui.security import (
    generate_session_token,
    validate_host_header,
    validate_origin_header,
)

FRONTEND_DIR = Path(__file__).resolve().parent / "frontend"


def create_app(
    *,
    workspace_root: Path,
    lock_path: Path,
    log_path: Path,
    port: int = 7700,
    session_token: str | None = None,
) -> FastAPI:
    """Create the hardened FastAPI app bound to loopback."""
    token = session_token or generate_session_token()

    @asynccontextmanager
    async def lifespan(fast_app: FastAPI):
        fast_app.state.shutting_down = False
        try:
            yield
        finally:
            fast_app.state.shutting_down = True

    app = FastAPI(
        title="CapGuard Local Console",
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.session_token = token
    app.state.shutting_down = False

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[f"http://127.0.0.1:{port}", f"http://localhost:{port}"],
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-CapGuard-Token"],
    )

    @app.middleware("http")
    async def host_and_origin_guard(request: Request, call_next: object) -> object:
        host_err = validate_host_header(request, port)
        if host_err is not None:
            return host_err
        origin_err = validate_origin_header(request, port)
        if origin_err is not None:
            return origin_err
        return await call_next(request)  # type: ignore[operator]

    app.include_router(
        build_router(
            workspace_root=workspace_root.resolve(),
            lock_path=lock_path.resolve(),
            log_path=log_path.resolve(),
            session_token=token,
        )
    )

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        index_file = FRONTEND_DIR / "index.html"
        if index_file.is_file():
            return HTMLResponse(index_file.read_text(encoding="utf-8"))
        return HTMLResponse("<h1>CapGuard</h1>", status_code=200)

    return app


def run_server(
    *,
    host: str = "127.0.0.1",
    port: int = 7700,
    workspace_root: Path = Path("."),
    lock_path: Path = Path("capguard-lock.json"),
    log_path: Path = Path(".capguard/events.jsonl"),
) -> None:
    """Start uvicorn strictly on 127.0.0.1 and print the one-time token URL."""
    if host != "127.0.0.1":
        raise ValueError(f"Binding to non-loopback host {host!r} is strictly forbidden")

    token = generate_session_token()
    app = create_app(
        workspace_root=workspace_root,
        lock_path=lock_path,
        log_path=log_path,
        port=port,
        session_token=token,
    )
    print(f"CapGuard Console: http://127.0.0.1:{port}/?token={token}", flush=True)
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        timeout_graceful_shutdown=1,
    )
