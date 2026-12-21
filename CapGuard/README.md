# CapGuard — Per-Dependency Capability Firewall

> **Least-privilege permissions for your third-party Python packages — 100% local, fail-closed, zero cloud telemetry.**

Modern Python apps pull in dozens or hundreds of third-party packages, most of them indirect (transitive) dependencies. Traditional security tools only check for *known* CVEs—they cannot stop a brand-new compromised update or hijacked maintainer account from reading your `.env` secrets, exfiltrating environment variables, or spawning a shell.

**CapGuard** acts like mobile app permissions for your dependencies: every package gets only the exact files, environment keys, network hosts, and executables it was approved to use.

---

## How CapGuard Works (3-Layer Defense)

```text
  [1. Install / CI Time]  capguard scan | diff | install | approve
         │  Static AST scan (never executes target code)
         ▼
  [capguard-lock.json]  ◄── Deterministic permission baseline & risk tiers
         │
  [2. Runtime]            capguard run [--learn|--warn|--enforce] -- python app.py
         ├── Layer 1 (watchdog/): sys.addaudithook + stack attribution -> blocks 3P & eval()
         ├── Layer 2 (sandbox/):  Linux Landlock ABI v1-v7 -> hard EACCES on ctypes/native bypass
         └── Pre-opened FD ────► [.capguard/events.jsonl] (logs written before PermissionError)
         │
  [3. Local Console]      capguard ui -> http://127.0.0.1:7700/?token=...
            Inspect Packages · Review Permission Diffs · Stream Live Alerts (SSE)
```

1. **Static Analysis & Safe Staging (`scanner/`, `installer/`, `policy/`):**
   * `capguard scan` parses installed packages using Python's `ast` module (**without executing any code**) to detect file I/O, environment variable reads, network calls, subprocesses, `eval`/`exec`/`ctypes`, and `setup.py` install scripts.
   * `capguard install` downloads archives into an isolated temp directory with install scripts disabled, checks for zip-slip/symlinks, diffs permissions, and pauses (`exit 2`) on `HIGH`/`CRITICAL` jumps.
2. **Per-Package Runtime Watchdog (`watchdog/`):**
   * Injected via `sitecustomize` before user or dependency code loads.
   * Walks the call stack past standard-library wrappers (`pathlib`, `urllib`, etc.) to pinpoint the exact calling package (`name@version`)—or `"__unknown__"` for `eval()`/`<string>`.
   * Always flushes the audit event to `.capguard/events.jsonl` (without ever logging raw secret values) *before* raising `PermissionError`.
3. **Linux Kernel Ceiling (`sandbox/`, Linux & WSL2):**
   * Probes the kernel's Landlock ABI (`v1`–`v7`) at runtime and applies `PR_SET_NO_NEW_PRIVS` + `landlock_restrict_self()` to the process-wide union of approved paths and TCP ports.
   * Keeps `capguard-lock.json` and `.capguard/` non-writable by the child process (logging flows through an inherited append-only FD).
   * Even if malicious code bypasses Python hooks via `ctypes` or a C extension, the Linux kernel denies unauthorized file/network access with `EACCES`.

---

## Quickstart

Create an isolated virtual environment (recommended so system Python stays untouched) and install CapGuard:

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
```

### Typical Workflow

1. **Check host OS & Landlock support:**
   ```bash
   capguard doctor
   ```
2. **Generate a deterministic permission baseline (`capguard-lock.json`):**
   ```bash
   capguard scan --path . --output capguard-lock.json
   ```
3. **Grant a scoped permission (wildcards `*` and `/` are always rejected):**
   ```bash
   capguard approve python-dotenv@1.2.4 --fs-read ./.env --confirm-critical --reason "Load startup config"
   ```
4. **Run your app under protection:**
   ```bash
   capguard run --enforce -- python app.py
   # Discovery mode (records what packages touch without blocking):
   capguard run --learn -- python app.py
   # Require Linux Landlock kernel wall (exits 3 if unavailable):
   capguard run --enforce --strict-os -- python app.py
   ```
5. **Gate dependency updates in CI:**
   ```bash
   capguard diff --lock capguard-lock.json
   capguard diff --lock capguard-lock.json --json
   ```
   Exits `0` when unchanged/narrowed, `2` on unapproved `MEDIUM`/`HIGH`/`CRITICAL` permission jumps.
6. **Inspect packages, diffs, and live alerts in the local console:**
   ```bash
   capguard ui --port 7700
   # Or preview with the included demo app fixture:
   capguard ui --path tests/fixtures/demo_app --lock tests/fixtures/demo_app/capguard-lock.json
   ```
   Open the printed `http://127.0.0.1:7700/?token=...` URL in your browser (press `Ctrl+C` in the terminal to stop).

See [docs/COMMANDS.md](docs/COMMANDS.md) for all commands, flags, and exit codes.

---

## Risk Tiers & Approval Rules

| Tier | Examples | Default Behavior |
| :--- | :--- | :--- |
| **`LOW`** | Package's own `site-packages/` dir, `/tmp/` | Auto-baselined (`status: "auto-baseline"`), does not fail `diff`. |
| **`MEDIUM`** | Workspace reads (`./data/`), `NODE_ENV`/`PORT`/`DEBUG` | Recorded in baseline; transitive additions require review (`exit 2`). |
| **`HIGH`** | Outbound network hosts, workspace writes, `eval`/`exec`/`importlib` | Flagged for explicit review; blocked in `--enforce` unless approved. |
| **`CRITICAL`** | `.env*`, `~/.ssh/*`, `*_KEY`/`*_SECRET`/`*_TOKEN`, `subprocess`, `ctypes`, `setup.py` | Requires `--confirm-critical` + explicit scoped target; `diff`/`install` exit `2`. |

* **No Wildcards:** `capguard approve` and `POST /api/approve` reject `*`, `**`, `/`, `0.0.0.0`, and `all`.
* **No Silent Version Carry-Over:** Approvals are pinned to exact `name@version`. Upgrading `1.0.0 -> 1.0.1` requires re-review.
* **Hardened Localhost UI:** `capguard ui` binds strictly to `127.0.0.1` (refuses `0.0.0.0`), validates `Host` and `Origin` headers against DNS rebinding/CSRF (`403`), and requires `X-CapGuard-Token` (`401`).

---

## 90-Second Stage Demo & Testing

### Automated Stage Demo (Linux / WSL2 / Docker)
```bash
bash demo/run_demo.sh
```
The script runs `capguard doctor`, boots the benign FastAPI demo app (`200 OK`), catches a poisoned `date-helper@1.0.1` update via `capguard diff` (`exit 2`), blocks live `ATK-01`–`ATK-03` attacks (`.env` read, `SECRET_KEY` exfil, `whoami` subprocess), and proves `ATK-05` (`ctypes` hook bypass) is stopped by Linux Landlock (`EACCES`).

### Running Tests
```bash
ruff check src tests
pytest -v
```

To run the full Linux Landlock suite from Windows using Docker Desktop (with WSL2 kernel Landlock enabled):
```powershell
docker run --rm --security-opt seccomp=unconfined -v "${PWD}:/src_ro:ro" python:3.13-slim bash -c "mkdir /work && tar -C /src_ro --exclude=.venv --exclude=.git -cf - . | tar -C /work -xf - && cd /work && python -m venv /tmp/venv && /tmp/venv/bin/pip install -q -e '.[dev]' && /tmp/venv/bin/pytest -v"
```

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

## Repository Structure

```text
CapGuard/
├── src/capguard/
│   ├── cli.py           # Typer CLI (doctor, scan, diff, install, approve, run, ui)
│   ├── scanner/         # Static Python AST & environment dependency scanners
│   ├── installer/       # Script-disabled archive staging & wheel promotion
│   ├── policy/          # Schema validation, risk tiers, differ, scoped approver
│   ├── watchdog/        # sys.addaudithook enforcement & stack-frame attribution
│   ├── sandbox/         # Host/Landlock ABI probe & Linux Landlock ctypes enforcer
│   ├── store/           # Append-only JSONL audit event writer & reader
│   └── ui/              # Hardened 127.0.0.1 FastAPI backend + 3-view dashboard
├── tests/
│   ├── unit/            # Schema, scanner, differ, approver, probe & UI security tests
│   └── attacks/         # Benign app, ATK-01..06, NEG-01..09 & Landlock bypass tests
├── demo/run_demo.sh     # 90-second end-to-end stage demo
└── docs/                # Architecture, threat model, schema, policy & command guide
```
