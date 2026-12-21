"""Hardened loopback-only FastAPI control plane and minimalist dashboard."""

from capguard.ui.server import create_app, run_server

__all__ = ["create_app", "run_server"]
