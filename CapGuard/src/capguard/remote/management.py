"""Local lifecycle management for a loopback inspection controller."""

import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path

HOME = Path.home() / "CapGuardServer"
HOST = "127.0.0.1"
PORT = 7790


def token():
    """Support explicit credentials and the existing Windows user DPAPI file."""
    value = os.environ.get("CAPGUARD_TOKEN")
    if value is None and os.name == "nt" and (HOME / "token.dpapi").is_file():
        powershell = (
            Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        )
        # Only a constant script is passed on the command line. Capture the secret privately.
        proc = subprocess.run(
            [
                str(powershell),
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$ErrorActionPreference='Stop'; "
                "$s=Get-Content -LiteralPath (Join-Path $HOME 'CapGuardServer/token.dpapi') "
                "| ConvertTo-SecureString; "
                "[Console]::Write([System.Net.NetworkCredential]::new('', $s).Password)",
            ],
            capture_output=True,
            timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if proc.returncode:
            raise RuntimeError("Cannot decrypt token.dpapi with this Windows account.")
        value = proc.stdout.decode("ascii")
    if not value or len(value) < 32 or not value.isascii() or not value.isprintable():
        raise RuntimeError("Configure CAPGUARD_TOKEN or the saved Windows token.")
    return value


def proof(key, challenge, body):
    return hmac.new(
        key.encode(), b"capguard-status-v1:" + challenge.encode() + b":" + body, hashlib.sha256
    ).hexdigest()


def verify(conn, key):
    """Authenticate a local listener before sending it any saved bearer credentials."""
    challenge = secrets.token_hex(32)
    conn.request(
        "GET",
        "/v1/status",
        headers={
            "X-CapGuard-Challenge": challenge,
            "X-CapGuard-Auth": proof(key, challenge, b"request"),
        },
    )
    response = conn.getresponse()
    body = response.read(1025)
    if (
        response.status != 200
        or len(body) > 1024
        or response.will_close
        or not hmac.compare_digest(
            response.getheader("X-CapGuard-Proof", "").encode(),
            proof(key, challenge, body).encode(),
        )
    ):
        raise RuntimeError("Port 7790 is occupied or the server credentials do not match.")
    return json.loads(body)


def status(key):
    try:
        with closing(http.client.HTTPConnection(HOST, PORT, timeout=3)) as conn:
            return verify(conn, key)
    except ConnectionRefusedError:
        return None


def stop_file(instance):
    if not re.fullmatch("[0-9a-f]{32}", instance):
        raise RuntimeError("This server is unmanaged. Stop it in its original terminal.")
    return HOME / f"{instance}.stop"


def stop(info):
    # A local request file avoids exposing a shutdown API to inspection clients.
    path = stop_file(info["instance"])
    if not path.with_suffix(".running").is_file():
        raise RuntimeError("Only the account running this controller can stop it locally.")
    path.touch()
    deadline = time.monotonic() + 110
    while path.exists():
        if time.monotonic() > deadline:
            raise RuntimeError("Shutdown unconfirmed. Check the controller log.")
        time.sleep(0.2)
    print("CapGuard stopped. Worker cleanup complete.")


def launch(key, *, background=False):
    from capguard.policy import parse_lockfile

    policy = Path(
        os.environ.get("CAPGUARD_POLICY", Path.home() / "capguard-server-lock.json")
    ).resolve()
    if not policy.is_file():
        raise RuntimeError(f"Missing policy: {policy}")
    try:
        if parse_lockfile(policy.read_text(encoding="utf-8")).ecosystem != "python":
            raise ValueError
    except ValueError:
        raise RuntimeError("Invalid Python policy. Server not started.") from None
    HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
    instance = secrets.token_hex(16)
    if not background:
        from capguard.remote.service import run_controller

        run_controller(key, policy, instance)
        return None
    log = HOME / "controller.log"
    env = dict(
        os.environ, CAPGUARD_POLICY=str(policy), CAPGUARD_TOKEN=key, CAPGUARD_INSTANCE=instance
    )
    flags = {}
    if os.name == "nt":
        flags["creationflags"] = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        flags["start_new_session"] = True
    with log.open("ab") as output:
        proc = subprocess.Popen(
            [sys.executable, "-I", "-m", "capguard.remote.service"],
            cwd=HOME,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=output,
            **flags,
        )
    deadline = time.monotonic() + 45
    print("Starting CapGuard and preparing Docker workers...", flush=True)
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"Startup failed. Check Docker, capguard-inspection:1 and {log}")
        info = status(key)
        if info:
            if info["instance"] != instance:
                raise RuntimeError("A different controller started on port 7790.")
            if info["registry"] and info["offline"]:
                return info
        time.sleep(0.3)
    stop_file(instance).touch()
    raise RuntimeError(f"Workers unavailable. Shutdown requested. Check Docker and {log}")


def manage(action, *, background=False):
    try:
        key = token()
        info = status(key)
        if not info and action != "start":
            print("CapGuard is stopped.")
            return int(action == "status")
        if action == "stop":
            stop(info)
            return 0
        if not info:
            info = launch(key, background=background)
            if info is None:
                return 0
        elif action == "start":
            print("Already running. Use 'capguard server stop' before changing modes.")
        print(
            f"CapGuard running at {HOST}:{PORT} (PID {info['pid']}). "
            f"Idle workers: {info['registry']} registry, {info['offline']} offline."
        )
        return 0
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
    except (OSError, ValueError, http.client.HTTPException, subprocess.SubprocessError):
        print(
            "Cannot manage CapGuard. Check the local configuration and port 7790.", file=sys.stderr
        )
    return 1
