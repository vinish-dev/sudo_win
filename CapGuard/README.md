# CapGuard — Per-Dependency Capability Firewall

CapGuard inspects Python packages before installation and enforces per-package permissions at runtime.

---

## Services & Architecture

CapGuard is split into five core services/components:

1. **Controller Service (`capguard-controller` / `remote/service.py`):** Authenticated HTTP + SSE service bound to `127.0.0.1:7790`. Schedules inspection jobs, caches verified wheels/reports in memory, and manages disposable Docker workers.
2. **Registry Worker (`remote/worker.py` `registry`):** Disposable Docker container with `--network bridge` (read-only root, non-root `65532:65532`). Fetches compatible wheel metadata and bytes from `pypi.org` and `files.pythonhosted.org`, verifies SHA-256 digests, and never imports or executes package code.
3. **Offline Inspection Worker (`remote/worker.py` `offline`):** Disposable Docker container with `--network none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, and non-root `65532:65532`. Runs static AST scanning, offline wheel installation (`--no-index --no-deps --only-binary=:all:`), and import probing (`remote/observe.py`).
4. **Local CLI & Runtime Guard (`capguard-local` / `cli.py`):** Runs static AST scanning (`scanner/`), diffing (`policy/`), script-disabled wheel staging (`installer/`), runtime `sys.addaudithook` attribution (`watchdog/`), append-only JSONL logging (`store/`), and Linux Landlock enforcement (`sandbox/`) directly on the host.
5. **Local Web Dashboard (`capguard-local ui` / `ui/server.py`):** Hardened `127.0.0.1` FastAPI web interface with token authentication and live SSE alerts for inspecting packages, reviewing diffs, and granting scoped permissions.

---

## Mode 1: Remote / Containerized Inspection (`capguard`)

This mode inspects packages inside disposable Docker containers without installing them into your local Python environment.

### A. Windows Setup & Usage (Single Machine with Docker Desktop)

**Prerequisites:** Python 3.11+, Git, and Docker Desktop running in **Linux container** mode.

1. **Verify prerequisites:**
   ```powershell
   py -3 --version
   docker info --format '{{.OSType}}'   # Must print: linux
   ```
2. **Install CapGuard and build the worker image:**
   ```powershell
   cd CapGuard
   $server = Join-Path $HOME 'CapGuardServer'
   $python = Join-Path $server 'venv\Scripts\python.exe'
   if (!(Test-Path $python)) { py -3 -m venv "$server\venv" }
   & $python -m pip install -e .
   docker build -f deployment/inspection.Dockerfile -t capguard-inspection:1 .
   ```
3. **Create the policy baseline and encrypted token:**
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
4. **Add `capguard` to your current PowerShell session:**
   ```powershell
   Set-Alias -Name capguard -Value "$HOME\CapGuardServer\venv\Scripts\capguard.exe"
   capguard --help
   ```
5. **Start the controller and run inspections:**
   * **Foreground (two terminals):**
     * Terminal 1: `capguard server start` (press `Ctrl+C` to stop)
     * Terminal 2:
       ```powershell
       capguard doctor
       capguard inspect six==1.17.0 --fresh
       capguard inspect requests --quick
       capguard inspect six==1.17.0 --deep
       capguard ui
       ```
   * **Background (single terminal):**
     ```powershell
     capguard server start --background
     capguard server status
     capguard inspect six==1.17.0
     capguard server stop
     ```

---

### B. Linux Setup & Usage (Server or Local Docker Engine)

**Prerequisites:** Python 3.11+, Docker Engine, and permission to manage Docker containers.

1. **Install CapGuard and build the worker image:**
   ```bash
   cd CapGuard
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -e .
   docker build -f deployment/inspection.Dockerfile -t capguard-inspection:1 .
   ```
2. **Create the policy baseline and start the controller:**
   ```bash
   export CAPGUARD_POLICY="$HOME/capguard-lock.json"
   python - <<'PY'
   import os
   from pathlib import Path
   from capguard.policy import serialize_lockfile
   from capguard.scan_lock import build_lockfile

   path = Path(os.environ["CAPGUARD_POLICY"])
   with path.open("x", encoding="utf-8") as f:
       f.write(serialize_lockfile(build_lockfile(path.parent, {})))
   PY

   read -rs -p 'Controller token: ' CAPGUARD_TOKEN
   export CAPGUARD_TOKEN
   capguard-controller
   ```
3. **Run inspections (from a second Linux terminal, or from Windows over an SSH tunnel):**
   * *Optional (from Windows to a Linux server):*
     ```powershell
     ssh -N -o ExitOnForwardFailure=yes -o StrictHostKeyChecking=yes -L 127.0.0.1:7790:127.0.0.1:7790 user@analysis-host
     $env:CAPGUARD_TOKEN = [System.Net.NetworkCredential]::new('', (Read-Host 'Controller token' -AsSecureString)).Password
     ```
   * *On Linux (with the same `CAPGUARD_TOKEN` exported):*
     ```bash
     capguard doctor
     capguard inspect six==1.17.0 --fresh
     capguard inspect requests --quick
     capguard inspect six==1.17.0 --deep
     capguard approve six==1.17.0 env_read MY_VAR
     capguard ui
     ```

### Remote Inspection Modes & Verdicts

| Command / Flag | What it does |
| --- | --- |
| `capguard inspect <pkg> --quick` | Static AST scan + policy diff only (no install or import) |
| `capguard inspect <pkg>` | Standard mode: static check + offline wheel install + import probe |
| `capguard inspect <pkg> --deep` | Deep mode: standard checks + module reload in a fresh child process |
| `--fresh` | Bypasses cached wheel artifacts and cached reports |
| `--json` | Outputs structured JSON instead of formatted text |

| Verdict | Exit Code | Meaning |
| --- | :---: | --- |
| `PASSED` | `0` | Selected checks found nothing requiring review. |
| `REVIEW REQUIRED` | `2` | Unapproved capabilities or runtime activity detected. |
| `BLOCKED` | `2` | Sandbox stopped a prohibited operation during import. |
| `INCONCLUSIVE` | `1` | Inspection could not complete. |

---

## Mode 2: Local Dependency Firewall (`capguard-local`)

This mode scans, installs, monitors, and enforces permissions directly in your project's local virtual environment.

### Setup (Windows & Linux)

```bash
cd CapGuard
python -m venv .venv
```

* **Windows PowerShell:**
  ```powershell
  .\.venv\Scripts\Activate.ps1
  pip install -e ".[dev]"
  ```
* **Linux / macOS:**
  ```bash
  source .venv/bin/activate
  pip install -e ".[dev]"
  ```

### Step-by-Step Usage

1. **Check OS and Linux Landlock support:**
   ```bash
   capguard-local doctor
   ```
2. **Generate a permission baseline (`capguard-lock.json`) without executing code:**
   ```bash
   capguard-local scan
   ```
3. **Check for permission jumps (useful in CI):**
   ```bash
   capguard-local diff
   ```
   Exits `0` if clean, `2` on unapproved `MEDIUM`/`HIGH`/`CRITICAL` jumps.
4. **Stage and install a package safely (scripts disabled, wheel-only, offline promotion):**
   ```bash
   capguard-local install requests==2.32.3
   ```
5. **Approve a specific scoped permission (wildcards `*` and `/` are rejected):**
   ```bash
   capguard-local approve python-dotenv@1.2.4 --fs-read ./.env --confirm-critical --reason "Load startup config"
   ```
6. **Run your application in a runtime mode:**
   * **Enforce mode (default — blocks unauthorized calls and logs to `.capguard/events.jsonl`):**
     ```bash
     capguard-local run -- python app.py
     ```
   * **Enforce + strict Linux Landlock kernel wall (Linux/WSL2 only; exits `3` if unavailable):**
     ```bash
     capguard-local run --strict-os -- python app.py
     ```
   * **Warn mode (allows calls, logs warnings, prints to stderr):**
     ```bash
     capguard-local run --warn -- python app.py
     ```
   * **Learn mode (records observed capabilities for review without blocking):**
     ```bash
     capguard-local run --learn -- python app.py
     ```
7. **Open the local web dashboard:**
   ```bash
   capguard-local ui
   ```
   Open the printed `http://127.0.0.1:7700/?token=...` URL in your browser. Press `Ctrl+C` to stop. (All commands default to `--path .`, `--lock capguard-lock.json`, and `--port 7700`; pass those flags only to override them.)

---

## OS Support & Boundaries

| Feature | Linux & WSL2 | Windows | macOS |
| --- | :---: | :---: | :---: |
| Remote Docker inspection (`capguard`) | Yes | Yes (Docker Desktop) | Yes |
| Static AST scan, diff & staged install (`capguard-local`) | Yes | Yes | Yes |
| Runtime `watchdog/` attribution & blocking | Yes | Yes | Yes |
| Local web dashboard (`capguard-local ui`) | Yes | Yes | Yes |
| **Linux Landlock kernel wall (ABI v1–v7)** | **Yes** | No (use WSL2/Docker) | No |

* **Honest Limits:** Python audit hooks (`sys.addaudithook`) provide per-package attribution inside the shared Python process, while Linux Landlock applies a process-wide kernel ceiling. Static AST scanning cannot resolve obfuscated `eval()`/`getattr()` calls or compiled native code—use `capguard-local run --enforce` or remote `capguard inspect` to catch runtime behavior.

---

## Repository Structure

```text
CapGuard/
├── deployment/
│   ├── inspection.Dockerfile              # Non-root Python 3.13 worker image for remote inspection
│   └── inspection.Dockerfile.dockerignore
├── docs/                                  # Detailed guides (COMMANDS.md, REMOTE_INSPECTION.md, ARCHITECTURE.md, etc.)
├── src/capguard/
│   ├── cli.py           # Local Typer CLI (`capguard-local`)
│   ├── remote/          # Remote inspection CLI (`capguard`), controller (`capguard-controller`), & Docker workers
│   ├── scanner/         # Static Python AST & environment dependency scanners
│   ├── installer/       # Script-disabled archive staging & wheel promotion
│   ├── policy/          # Schema validation, risk tiers, differ, scoped approver
│   ├── watchdog/        # sys.addaudithook enforcement & stack-frame attribution
│   ├── sandbox/         # Host/Landlock ABI probe & Linux Landlock ctypes enforcer
│   ├── store/           # Append-only JSONL audit event writer & reader
│   └── ui/              # Hardened 127.0.0.1 FastAPI backend + 3-view dashboard
└── tests/               # Unit tests & attack suite
```

---

## TODO

- [ ] Move `CapGuard/` to the repository root when transferring to the club repository so `pyproject.toml` sits at the top level.
- [ ] Build and attach `.whl` / `.tar.gz` artifacts to a GitHub Release (`v0.1.0`) for one-command `pipx install` / `pip install` without cloning.
- [ ] Publish the `capguard` package to PyPI (check package name availability first).
- [ ] Publish the `capguard-inspection:1` worker image to a container registry (`ghcr.io` or Docker Hub) so users do not need to build `deployment/inspection.Dockerfile` locally.
