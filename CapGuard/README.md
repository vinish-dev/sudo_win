# CapGuard — Per-Dependency Capability Firewall

CapGuard inspects a Python package before you decide whether to trust it. One
Docker worker downloads the package from PyPI. A separate worker without external
network access checks its code, installs it and tests what happens when it loads.
The terminal displays the findings and a verdict. Even `capguard install` leaves
the candidate out of your local Python environment.

## Phase 7 setup

Choose the setup that matches your environment.

- **One Windows laptop:** Follow the steps below to run the server and client
  on the same computer. Docker isolates the inspection, but the package still
  reaches this machine.
- **Separate server:** Follow the [Linux server and SSH client guide](docs/REMOTE_INSPECTION.md#prepare-the-remote-service)
  to keep candidate packages off the client computer. Only the server needs Docker.
- **Already configured:** Skip to [Run an inspection](#run-an-inspection).

### 1. Check prerequisites and open the project

Install Git, Python 3.11 or newer with the Windows Python launcher, and Docker
Desktop. Start Docker Desktop in Linux container mode. In PowerShell, check
that Python reports at least 3.11 and Docker reports `linux`.

```powershell
py -3 --version
docker info --format '{{.OSType}}'
```

For a fresh checkout, run the following commands from the directory where you
want to keep the repository. If you already have Phase 7, open the existing
`CapGuard` directory containing `pyproject.toml` and skip cloning.

```powershell
git clone --branch feat/phase-7 https://github.com/vinish-dev/sudo_win.git
Set-Location .\sudo_win\CapGuard
```

### 2. Install CapGuard and build the worker image

Run the remaining setup steps in the same PowerShell window. These commands
use the virtual environment's Python directly, so you do not need to activate
it or change PowerShell's execution policy.

```powershell
$server = Join-Path $HOME 'CapGuardServer'
$python = Join-Path $server 'venv\Scripts\python.exe'
if (!(Test-Path $python)) { py -3 -m venv "$server\venv" }
& $python -m pip install -e .
docker build -f deployment/inspection.Dockerfile -t capguard-inspection:1 .
```

If either installation fails, resolve the error before continuing. The editable
installation uses this checkout, so keep it in place. Rebuild the image after
changing worker code.

### 3. Create the policy and save a private token

The policy records which permissions packages already have. For a first demo,
an empty policy treats every package as new. The following commands keep an
existing policy and token intact. Windows encrypts the token for your user
account. Use that same account to run the server and client.

```powershell
$policy = Join-Path $HOME 'capguard-server-lock.json'
if (!(Test-Path $policy)) {
    @'
from pathlib import Path
from capguard.policy import serialize_lockfile
from capguard.scan_lock import build_lockfile

path = Path.home() / "capguard-server-lock.json"
with path.open("x", encoding="utf-8") as output:
    output.write(serialize_lockfile(build_lockfile(path.parent, {})))
'@ | & $python -
}

$tokenFile = Join-Path $server 'token.dpapi'
if (!(Test-Path $tokenFile)) {
    $secret = & $python -c "import secrets; print(secrets.token_hex(32))"
    if ($LASTEXITCODE -ne 0 -or $secret.Length -ne 64) { throw 'Token generation failed' }
    ConvertTo-SecureString $secret -AsPlainText -Force |
        ConvertFrom-SecureString | Set-Content -LiteralPath $tokenFile
    Remove-Variable secret
}
```

Keep the token out of version control. If you previously set `CAPGUARD_TOKEN`
or `CAPGUARD_POLICY`, those environment variables override the saved defaults.

### 4. Make the command available

If `capguard --help` already lists `server` and `inspect`, you can skip this step.
Otherwise, run this line in **each** PowerShell terminal you use for the demo.

```powershell
Set-Alias -Name capguard -Value "$HOME\CapGuardServer\venv\Scripts\capguard.exe"
capguard --help
```

The alias lasts for the current terminal. For a permanent shortcut, copy only
`capguard.exe` from the directory above into a personal directory already on
your PATH, such as `$HOME\.local\bin`. Check `Get-Command capguard` in a new
terminal to verify which launcher Windows uses.

## Run an inspection

Start Docker Desktop. In **Terminal 1**, start the server and leave it open.

```powershell
capguard server start
```

Wait for the server to report that it is listening on `127.0.0.1:7790`.
In **Terminal 2**, run a fresh inspection, then repeat it to see a cache hit.

```powershell
capguard doctor
capguard inspect six==1.17.0 --fresh
capguard inspect six==1.17.0
capguard ui
```

Terminal 1 shows worker assignments, inspection stages and cleanup. Terminal 2
shows the verdict. With an empty policy, `six==1.17.0` can return
**REVIEW REQUIRED** for dynamic code. This asks you to review the capability
before trusting the package. It does not establish that the package is malicious.
`capguard ui` shows recent results in the terminal.

| Verdict | Meaning | Exit code |
| --- | --- | --- |
| PASSED | The selected checks found nothing requiring review. | 0 |
| REVIEW REQUIRED | Review the reported capabilities or activity. | 2 |
| BLOCKED | The sandbox stopped a prohibited action during import. | 2 |
| INCONCLUSIVE | The inspection could not finish. | 1 |

For a code-only check, use `capguard inspect requests --quick`. Standard mode
installs only the selected wheel. If the package needs other dependencies to
load, the import test may be inconclusive. See [coverage and limits](docs/REMOTE_INSPECTION.md#coverage-and-verification).

Press **Ctrl+C** in Terminal 1 to stop the server and clean up workers. For a
single-terminal workflow, use background mode instead.

```powershell
capguard server start --background
capguard server status
capguard inspect six==1.17.0
capguard server stop
```

If startup fails, check that Docker Desktop is running, then run
`docker image inspect capguard-inspection:1` to verify the image exists.
Background logs are in `$HOME\CapGuardServer\controller.log`.

## Phase 6 local workflows

The following guide describes the explicitly local `capguard-local` command and demo.
These can read and change the local environment. They are never invoked by the remote CLI.

Modern Python apps pull in dozens or hundreds of third-party packages, most of them indirect (transitive) dependencies. Traditional security tools only check for *known* CVEs—they cannot stop a brand-new compromised update or hijacked maintainer account from reading your `.env` secrets, exfiltrating environment variables, or spawning a shell.

**CapGuard** acts like mobile app permissions for your dependencies: every package gets only the exact files, environment keys, network hosts, and executables it was approved to use.

---

## How CapGuard Works (3-Layer Defense)

```text
  [1. Install / CI Time]  capguard-local scan | diff | install | approve
         │  Static AST scan (never executes target code)
         ▼
  [capguard-lock.json]  ◄── Deterministic permission baseline & risk tiers
         │
  [2. Runtime]            capguard-local run [--learn|--warn|--enforce] -- python app.py
         ├── Layer 1 (watchdog/): sys.addaudithook + stack attribution -> blocks 3P & eval()
         ├── Layer 2 (sandbox/):  Linux Landlock ABI v1-v7 -> hard EACCES on ctypes/native bypass
         └── Pre-opened FD ────► [.capguard/events.jsonl] (logs written before PermissionError)
         │
  [3. Local Console]      capguard-local ui -> http://127.0.0.1:7700/?token=...
            Inspect Packages · Review Permission Diffs · Stream Live Alerts (SSE)
```

1. **Static Analysis & Safe Staging (`scanner/`, `installer/`, `policy/`):**
   * `capguard-local scan` parses installed packages using Python's `ast` module (**without executing any code**) to detect file I/O, environment variable reads, network calls, subprocesses, `eval`/`exec`/`ctypes`, and `setup.py` install scripts.
   * `capguard-local install` downloads archives into an isolated temp directory with install scripts disabled, checks for zip-slip/symlinks, diffs permissions, and pauses (`exit 2`) on `HIGH`/`CRITICAL` jumps.
2. **Per-Package Runtime Watchdog (`watchdog/`):**
   * Injected via `sitecustomize` before user or dependency code loads.
   * Walks the call stack past standard-library wrappers (`pathlib`, `urllib`, etc.) to pinpoint the exact calling package (`name@version`)—or `"__unknown__"` for `eval()`/`<string>`.
   * Always flushes the audit event to `.capguard/events.jsonl` (without ever logging raw secret values) *before* raising `PermissionError`.
3. **Linux Kernel Ceiling (`sandbox/`, Linux & WSL2):**
   * Probes the kernel's Landlock ABI (`v1`–`v7`) at runtime and applies `PR_SET_NO_NEW_PRIVS` + `landlock_restrict_self()` to the process-wide union of approved paths and TCP ports.
   * Keeps `capguard-lock.json` and `.capguard/` non-writable by the child process (logging flows through an inherited append-only FD).
   * Even if malicious code bypasses Python hooks via `ctypes` or a C extension, the Linux kernel denies unauthorized file/network access with `EACCES`.

---

## Phase 6 local quickstart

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
   capguard-local doctor
   ```
2. **Generate a deterministic permission baseline (`capguard-lock.json`):**
   ```bash
   capguard-local scan --path . --output capguard-lock.json
   ```
3. **Grant a scoped permission (wildcards `*` and `/` are always rejected):**
   ```bash
   capguard-local approve python-dotenv@1.2.4 --fs-read ./.env --confirm-critical --reason "Load startup config"
   ```
4. **Run your app under protection:**
   ```bash
   capguard-local run --enforce -- python app.py
   # Discovery mode (records what packages touch without blocking):
   capguard-local run --learn -- python app.py
   # Require Linux Landlock kernel wall (exits 3 if unavailable):
   capguard-local run --enforce --strict-os -- python app.py
   ```
5. **Gate dependency updates in CI:**
   ```bash
   capguard-local diff --lock capguard-lock.json
   capguard-local diff --lock capguard-lock.json --json
   ```
   Exits `0` when unchanged/narrowed, `2` on unapproved `MEDIUM`/`HIGH`/`CRITICAL` permission jumps.
6. **Inspect packages, diffs, and live alerts in the local console:**
   ```bash
   capguard-local ui --port 7700
   # Or preview with the included demo app fixture:
   capguard-local ui --path tests/fixtures/demo_app --lock tests/fixtures/demo_app/capguard-lock.json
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

* **No Wildcards:** `capguard-local approve` and `POST /api/approve` reject `*`, `**`, `/`, `0.0.0.0`, and `all`.
* **No Silent Version Carry-Over:** Approvals are pinned to exact `name@version`. Upgrading `1.0.0 -> 1.0.1` requires re-review.
* **Hardened Localhost UI:** `capguard-local ui` binds strictly to `127.0.0.1` (refuses `0.0.0.0`), validates `Host` and `Origin` headers against DNS rebinding/CSRF (`403`), and requires `X-CapGuard-Token` (`401`).

---

## 90-Second Stage Demo & Testing

### Automated Stage Demo (Linux / WSL2 / Docker)
```bash
bash demo/run_demo.sh
```
The script runs `capguard-local doctor`, boots the benign FastAPI demo app (`200 OK`), catches a poisoned `date-helper@1.0.1` update via `capguard-local diff` (`exit 2`), blocks live `ATK-01`–`ATK-03` attacks (`.env` read, `SECRET_KEY` exfil, `whoami` subprocess), and proves `ATK-05` (`ctypes` hook bypass) is stopped by Linux Landlock (`EACCES`).

### Running Tests
```bash
ruff check src tests demo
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
| Safe staged install (`capguard-local install`) & `diff` | Yes | Yes | Yes |
| App-level watchdog attribution & soft-blocking | Yes | Yes | Yes |
| Hardened `127.0.0.1` dashboard & live SSE alerts | Yes | Yes | Yes |
| **Linux Landlock kernel wall (ABI v1–v7)** | **Yes** | No (use WSL2/Docker) | No |

### Honest Platform Limitations
* **PEP 578 / PEP 551 (`sys.addaudithook`):** App-level hooks provide per-package stack attribution and soft-blocking inside the shared Python process, but are *not* an unbreakable sandbox on their own. CapGuard always logs events to `.capguard/events.jsonl` before raising `PermissionError`.
* **Process-Wide Landlock Granularity:** Linux Landlock restricts the entire OS process/thread tree (the union of approved capabilities), not individual Python modules. `watchdog/` enforces per-package isolation inside that ceiling.
* **Landlock ABI Scope:** TCP port rules require Landlock ABI v4+ (Linux 6.7+); IPC/signal scoping requires ABI v6+; UDP port filtering is never assumed below ABI v10.
* **Static AST Blind Spots:** Static AST scanning (`capguard-local scan`) cannot statically resolve obfuscated `eval()`/`getattr()` calls or compiled native code—use `capguard-local run --enforce` to block unattributed dynamic calls (`__unknown__`) at runtime.

---

## Repository Structure

```text
CapGuard/
├── deployment/
│   ├── inspection.Dockerfile              # Non-root Python 3.13 worker image for remote inspection
│   └── inspection.Dockerfile.dockerignore
├── src/capguard/
│   ├── cli.py           # Local Typer CLI (`capguard-local`: doctor, scan, diff, install, approve, run, ui)
│   ├── remote/          # Remote inspection CLI (`capguard`), controller (`capguard-controller`), & Docker workers
│   ├── scanner/         # Static Python AST & environment dependency scanners
│   ├── installer/       # Script-disabled archive staging & wheel promotion
│   ├── policy/          # Schema validation, risk tiers, differ, scoped approver
│   ├── watchdog/        # sys.addaudithook enforcement & stack-frame attribution
│   ├── sandbox/         # Host/Landlock ABI probe & Linux Landlock ctypes enforcer
│   ├── store/           # Append-only JSONL audit event writer & reader
│   └── ui/              # Hardened 127.0.0.1 FastAPI backend + 3-view dashboard
├── tests/
│   ├── unit/            # Schema, scanner, differ, approver, probe, remote & UI security tests
│   └── attacks/         # Benign app, ATK-01..06, NEG-01..09 & Landlock bypass tests
├── demo/
│   ├── run_demo.sh                    # 90-second end-to-end stage demo
│   └── demo_install_network_block.py  # Standalone install-time network block demo
└── docs/                # Architecture, remote inspection, threat model, schema, policy & command guide
```
