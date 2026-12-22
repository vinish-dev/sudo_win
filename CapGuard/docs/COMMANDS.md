# CapGuard CLI Command Guide

> **Note:** If you installed CapGuard into a project-local `.venv`, prefix commands with `.\.venv\Scripts\capguard.exe` (Windows) or `.venv/bin/capguard` (Linux/macOS), or activate the virtual environment first.

---

## Quick Reference

| Command | Purpose | Exit Codes |
| :--- | :--- | :--- |
| `capguard doctor` | Inspect OS, CPU arch, Python, active LSMs, and Landlock ABI | `0` |
| `capguard scan` | Statically scan dependencies and write `capguard-lock.json` | `0` |
| `capguard diff` | Compare current dependencies against `capguard-lock.json` | `0` clean, `1` bad lockfile, `2` blocking jump |
| `capguard install <pkg>` | Stage package (scripts off), scan & diff before wheel install | `0` ok/inspected, `1` error, `2` needs review |
| `capguard approve <pkg@ver>` | Grant one scoped permission (no `*`/`/` wildcards) | `0` granted, `1` rejected |
| `capguard run -- <cmd>` | Run target app under `watchdog/` and Linux Landlock | child exit code, `1` bad lockfile, `3` `--strict-os` |
| `capguard ui` | Launch hardened `127.0.0.1` local dashboard + token URL | `0`, `1` non-loopback host |

---

## Commands & Examples

### `capguard doctor`
Reports host OS, CPU architecture, Python version, `/sys/kernel/security/lsm` (on Linux), and live Landlock ABI version (or `unavailable` on Windows/macOS).

```bash
capguard doctor
```

---

### `capguard scan`
Statically parses installed Python packages via `ast` (never executes package code) and writes a deterministic `capguard-lock.json`.

**Options:**
* `--path PATH` — Project root directory (default: `.`)
* `--output PATH` — Output lockfile path (default: `capguard-lock.json`)
* `--site-packages PATH` — Optional custom `site-packages` directory

```bash
capguard scan --path . --output capguard-lock.json
```

---

### `capguard diff`
Compares the current environment against `capguard-lock.json` and flags `LOW`/`MEDIUM`/`HIGH`/`CRITICAL` permission jumps.

**Options:**
* `--lock PATH` — Existing lockfile path (default: `capguard-lock.json`)
* `--path PATH` — Project root directory (default: `.`)
* `--json` — Emit machine-readable `DiffReport` JSON
* `--site-packages PATH` — Optional custom `site-packages` directory

```bash
capguard diff --lock capguard-lock.json
capguard diff --lock capguard-lock.json --json
```

---

### `capguard install <pkg_spec>`
Downloads or reads a local `.whl`/`.tar.gz`/`.zip` into an isolated temp directory with install scripts disabled, validates archive paths against zip-slip/symlinks, scans & diffs against `capguard-lock.json`, and installs only reviewed wheels (`--no-deps --no-index`).

**Options:**
* `--lock PATH` — Existing lockfile path (default: `capguard-lock.json`)
* `--index-url URL` — Optional PyPI-compatible index (e.g. `https://test.pypi.org` or loopback `http://127.0.0.1:<port>`)
* `--sandbox-test` — Test-import the wheel in an isolated disposable sandbox venv (with zero access to your main project) under `capguard run --enforce` before allowing `pip` to install

```bash
capguard install ./dist/my_pkg-1.0.0-py3-none-any.whl --lock capguard-lock.json --sandbox-test
capguard install my-pkg==1.0.0 --index-url https://test.pypi.org --sandbox-test --lock capguard-lock.json
```

---

### `capguard approve <package_id>`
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
capguard approve python-dotenv@1.2.4 --fs-read ./.env --confirm-critical --reason "Startup config"
```

---

### `capguard run [OPTIONS] -- <cmd...>`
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
capguard run --enforce -- python app.py
capguard run --enforce --strict-os -- python app.py
capguard run --learn --log .capguard/events.jsonl -- python app.py
```

---

### `capguard ui`
Starts the hardened `127.0.0.1` FastAPI + dashboard server and prints a one-time `http://127.0.0.1:<port>/?token=...` URL.

**Options:**
* `--port INT` — Loopback port (default: `7700`)
* `--host TEXT` — Bind address; must remain `127.0.0.1` (default: `127.0.0.1`)
* `--path PATH` — Project root directory (default: `.`)
* `--lock PATH` — Lockfile path (default: `capguard-lock.json`)
* `--log PATH` — JSONL event log path (default: `.capguard/events.jsonl`)

```bash
capguard ui --port 7700
```
