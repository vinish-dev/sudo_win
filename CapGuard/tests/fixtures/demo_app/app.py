"""Benign FastAPI demo app using python-dotenv and date-helper."""

from __future__ import annotations

import json
import os
from pathlib import Path

from date_helper import format_iso
from dotenv import load_dotenv
from fastapi import FastAPI

load_dotenv(Path(__file__).resolve().parent / ".env", interpolate=False)

app = FastAPI(title="CapGuard Demo App")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "env": os.getenv("APP_ENV", "unknown")}


@app.get("/orders")
def orders() -> dict[str, str]:
    return {"timestamp": format_iso(), "status": "ready"}


def check_upstream() -> None:
    import httpx

    config = json.loads(Path("config.json").read_text(encoding="utf-8"))
    response = httpx.get(config["url"], trust_env=False)
    assert response.status_code == 200
    Path("tmp/run.log").write_text(response.text, encoding="utf-8")
