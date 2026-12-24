# CapGuard CLI Command Guide

CapGuard provides two CLIs in [pyproject.toml](../pyproject.toml):
* **`capguard`** (`capguard.remote.client:main`) — Phase 7 remote inspection client (talks to `capguard-controller` on `127.0.0.1:7790`). See [REMOTE_INSPECTION.md](REMOTE_INSPECTION.md) for full setup and server details.
* **`capguard-local`** (`capguard.cli:app`) — Phase 1–6 local CLI for scanning, installing, approving, and running apps directly in your local environment.

> **Note:** If you installed CapGuard into a project-local `.venv`, prefix commands with `.\.venv\Scripts\<cmd>.exe` (Windows) or `.venv/bin/<cmd>` (Linux/macOS), or activate the virtual environment first.

---

## Remote CLI Quick Reference (`capguard`)

| Command | Purpose | Exit Codes |
| :--- | :--- | :--- |
| `capguard server start [--background]` | Start the local controller (foreground or detached) | `0` ok, `1` error |
| `capguard server status` / `stop` | Check controller PID/idle workers or stop it | `0` ok, `1` error |
| `capguard doctor [--json]` | Test remote worker availability | `0` healthy, `1` error |
| `capguard inspect <pkg> [--quick\|--deep] [--fresh] [--json]` | Inspect a PyPI package in disposable Docker workers | `0` passed, `1` inconclusive/error, `2` review/blocked |
| `capguard scan <pkg> [--fresh] [--json]` | Static capabilities check in the remote worker | `0` passed, `1` error, `2` review |
| `capguard diff <pkg> [--fresh] [--json]` | Static diff against the remote lockfile | `0` passed, `1` error, `2` review |
| `capguard install <pkg> [--deep] [--fresh] [--json]` | Install and import-probe in a disposable remote worker only | `0` passed, `1` error, `2` review/blocked |
| `capguard run <pkg> [--deep] [--fresh] [--json]` | Run the remote import probe (never a local command) | `0` passed, `1` error, `2` review/blocked |
| `capguard approve <pkg> <action> <target> [--confirm-critical] [--json]` | Grant a scoped capability in the remote policy | `0` ok, `1` error |
| `capguard ui [--json]` | Show recent remote inspection reports in the terminal | `0` ok, `1` error |

---

## Local CLI Quick Reference (`capguard-local`)

| Command | Purpose | Exit Codes |
| :--- | :--- | :--- |
| `capguard-local doctor` | Inspect OS, CPU arch, Python, active LSMs, and Landlock ABI | `0` |
| `capguard-local scan` | Statically scan dependencies and write `capguard-lock.json` | `0` |
| `capguard-local diff` | Compare current dependencies against `capguard-lock.json` | `0` clean, `1` bad lockfile, `2` blocking jump |
| `capguard-local install <pkg>` | Stage package (scripts off), scan & diff before wheel install | `0` ok/inspected, `1` error, `2` needs review |
| `capguard-local approve <pkg@ver>` | Grant one scoped permission (no `*`/`/` wildcards) | `0` granted, `1` rejected |
| `capguard-local run -- <cmd>` | Run target app under `watchdog/` and Linux Landlock | child exit code, `1` bad lockfile, `3` `--strict-os` |
| `capguard-local ui` | Launch hardened `127.0.0.1` local dashboard + token URL | `0`, `1` non-loopback host |

---

## Commands & Examples

### `capguard-local doctor`
Reports host OS, CPU architecture, Python version, `/sys/kernel/security/lsm` (on Linux), and live Landlock ABI version (or `unavailable` on Windows/macOS).

```bash
capguard-local doctor
```

---

### `capguard-local scan`
Statically parses installed Python packages via `ast` (never executes package code) and writes a deterministic `capguard-lock.json`.

**Options:**
* `--path PATH` — Project root directory (default: `.`)
* `--output PATH` — Output lockfile path (default: `capguard-lock.json`)
* `--site-packages PATH` — Optional custom `site-packages` directory

```bash
capguard-local scan --path . --output capguard-lock.json
```

---

### `capguard-local diff`
Compares the current environment against `capguard-lock.json` and flags `LOW`/`MEDIUM`/`HIGH`/`CRITICAL` permission jumps.

**Options:**
* `--lock PATH` — Existing lockfile path (default: `capguard-lock.json`)
* `--path PATH` — Project root directory (default: `.`)
* `--json` — Emit machine-readable `DiffReport` JSON
* `--site-packages PATH` — Optional custom `site-packages` directory

```bash
capguard-local diff --lock capguard-lock.json
capguard-local diff --lock capguard-lock.json --json
```

---

### `capguard-local install <pkg_spec>`
Downloads or reads a local `.whl`/`.tar.gz`/`.zip` into an isolated temp directory with install scripts disabled, validates archive paths against zip-slip/symlinks, scans & diffs against `capguard-lock.json`, and installs only reviewed wheels (`--no-deps --no-index`).

**Options:**
* `--lock PATH` — Existing lockfile path (default: `capguard-lock.json`)

```bash
capguard-local install ./dist/my_pkg-1.0.0-py3-none-any.whl --lock capguard-lock.json
capguard-local install requests==2.32.3 --lock capguard-lock.json
```

---

### `capguard-local approve <package_id>`
Grants a single scoped permission to an exact `name@version`. Rejects wildcards (`*`, `**`, `/`, `0.0.0.0`, `all`) and requires `--confirm-critical` for `CRITICAL` targets.

**Options (specify exactly one action):**
* `--fs-read TARGET` — Allow scoped read path
* `--fs-write TARGET` — Allow scoped write path
* `--env KEY` — Allow scoped environment variable key
* `--net HOST` — Allow scoped `host[:port]`
* `--exec BIN` — Allow scoped executable
* `--reason TEXT` — Justification stored in `capguard-lock.json` (default: `"Approved via CLI"`)
* `--confirm-critical` — Required for `CRITICAL` targets
* `--lock PATH` — Lockfile path (default: `capguard-lock.json`)

```bash
capguard-local approve python-dotenv@1.2.4 --fs-read ./.env --confirm-critical --reason "Startup config"
```

---

### `capguard-local run [OPTIONS] -- <cmd...>`
Runs a target command with `watchdog/` (`sys.addaudithook`) and Linux Landlock (on Linux/WSL2) enforced before user or dependency code loads.

**Options:**
* `--enforce` — Block unauthorized calls and log to `.capguard/events.jsonl` *(default)*
* `--warn` — Allow calls, log warnings, and print to `stderr`
* `--learn` — Allow calls and record candidate events for review
* `--strict-os` — Abort with exit code `3` if Linux Landlock is unavailable
* `--lock PATH` — Lockfile path (default: `capguard-lock.json`)
* `--log PATH` — Append-only JSONL event log path (default: `.capguard/events.jsonl`)
* `--path PATH` — Workspace root directory (default: `.`)

```bash
capguard-local run --enforce -- python app.py
capguard-local run --enforce --strict-os -- python app.py
capguard-local run --learn --log .capguard/events.jsonl -- python app.py
```

---

### `capguard-local ui`
Starts the hardened `127.0.0.1` FastAPI + dashboard server and prints a one-time `http://127.0.0.1:<port>/?token=...` URL.

**Options:**
* `--port INT` — Loopback port (default: `7700`)
* `--host TEXT` — Bind address; must remain `127.0.0.1` (default: `127.0.0.1`)
* `--path PATH` — Project root directory (default: `.`)
* `--lock PATH` — Lockfile path (default: `capguard-lock.json`)
* `--log PATH` — JSONL event log path (default: `.capguard/events.jsonl`)

```bash
capguard-local ui --port 7700
```
