# CapGuard — Per-Dependency Capability Firewall

> **Least-privilege permissions for your third-party Python packages—100% local, fail-closed, zero cloud telemetry.**

CapGuard scans your dependencies into a deterministic permission lockfile (`capguard-lock.json`), stages and inspects packages before install scripts can run (`capguard install`), attributes and soft-blocks unauthorized runtime calls inside your app (`sys.addaudithook`), enforces a hard process-wide **Linux Landlock** kernel ceiling on Linux/WSL2, and serves a hardened `127.0.0.1` dashboard (`capguard ui`) for reviewing diffs and live alerts.

---

## Quickstart

Create an isolated virtual environment and install CapGuard:

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
```

### Verified CLI Workflow

1. **Check host OS & Landlock ABI:**
   ```bash
   capguard doctor
   ```
2. **Generate a deterministic baseline lockfile:**
   ```bash
   capguard scan --path . --output capguard-lock.json
   ```
3. **Gate dependency updates & staging before install scripts run:**
   ```bash
   capguard diff --lock capguard-lock.json
   capguard install ./path/to/wheel_or_sdist.whl --lock capguard-lock.json
   ```
4. **Grant a scoped permission (wildcards `*` and `/` are always rejected):**
   ```bash
   capguard approve python-dotenv@1.2.4 --fs-read ./.env --confirm-critical --reason "Startup config"
   ```
5. **Run your app under watchdog + Linux Landlock:**
   ```bash
   capguard run --enforce -- python app.py
   # Require Linux Landlock (exit 3 if unavailable):
   capguard run --enforce --strict-os -- python app.py
   ```
6. **Inspect packages, diffs, and live alerts in the hardened local console:**
   ```bash
   capguard ui --port 7700
   ```
   Open the printed `http://127.0.0.1:7700/?token=...` URL in your browser.

---

## 90-Second Stage Demo (Linux / WSL2 / Docker)

```bash
bash demo/run_demo.sh
```

The script walks through `capguard doctor`, benign FastAPI execution, `capguard diff` catching a `CRITICAL` jump (`exit 2`), live `ATK-01`–`ATK-03` blocks, and `ATK-05` (`ctypes` hook bypass caught by Linux Landlock with `EACCES`).

---

## OS Support & Honest Security Boundaries

| Feature | Linux & WSL2 | Native Windows | macOS |
| :--- | :---: | :---: | :---: |
| Static AST scanner & `capguard-lock.json` | Yes | Yes | Yes |
| Safe staged install (`capguard install`) & `diff` | Yes | Yes | Yes |
| App-level watchdog attribution & soft-blocking | Yes | Yes | Yes |
| Hardened `127.0.0.1` dashboard & live SSE alerts | Yes | Yes | Yes |
| **Linux Landlock kernel wall (ABI v1–v7)** | **Yes** | No (use WSL2/Docker) | No |

### Honest Platform Limitations
* **PEP 578 / PEP 551 (`sys.addaudithook`):** App-level hooks provide per-package stack attribution and soft-blocking inside the shared Python process, but are *not* an unbreakable sandbox on their own. CapGuard always logs events to `.capguard/events.jsonl` before raising `PermissionError`.
* **Process-Wide Landlock Granularity:** Linux Landlock restricts the entire OS process/thread tree (the union of approved capabilities), not individual Python modules. `watchdog/` enforces per-package isolation inside that ceiling.
* **Landlock ABI Scope:** TCP port rules require Landlock ABI v4+ (Linux 6.7+); IPC/signal scoping requires ABI v6+; UDP port filtering is never assumed below ABI v10.
* **Static AST Blind Spots:** Static AST scanning (`capguard scan`) cannot statically resolve obfuscated `eval()`/`getattr()` calls or compiled native code—use `capguard run --enforce` to block unattributed dynamic calls (`__unknown__`) at runtime.

---

## Verification

```bash
ruff check src tests
pytest -v
```
