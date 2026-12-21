"""Preload sitecustomize injected via PYTHONPATH by `capguard run`."""

import os

if os.environ.get("CAPGUARD_LOCKFILE"):
    from capguard.watchdog.bootstrap import bootstrap_from_env

    bootstrap_from_env()
