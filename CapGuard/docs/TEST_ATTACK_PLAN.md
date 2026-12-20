# CapGuard — Adversarial Test & Attack Plan (`TEST_ATTACK_PLAN.md`)

> **Document Purpose:** Executable verification and red-team specification for human engineers and AI coding agents (`agy` / Antigravity). Proves three things: (1) benign apps do not break, (2) real supply-chain attacks are blocked and attributed accurately, and (3) every security boundary fails closed.
> **Alignment:** Strictly aligned with `PRD.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `SCHEMA_SPEC.md`, and `POLICY_RULES.md`.

---

## 1. Golden Rule of Adversarial Testing (Control vs. Protected)

Every malicious test in this suite **must** run in two phases so we never ship a fake or broken test:

1. **Unprotected Control Run (Baseline Proof):** Run the exact attack payload *without* `capguard` and assert that the attack **succeeds** (e.g., `.env` is read, mock attacker server on `127.0.0.1:9999` receives `SECRET_KEY`, `whoami` returns output).
2. **Protected Enforcement Run (`capguard run --enforce`):** Run the exact same payload *through* `capguard` and assert:
   * The attack **fails** (`PermissionError` / `EACCES` / non-zero exit code).
   * The mock attacker server receives **0 requests**.
   * `store/` (`events.jsonl` / SQLite) records a `decision: "block"` event with the exact offending `package` (`name@version`), `action`, and `target` — and **zero raw secret values**.

---

## 2. Test Directory & Fixture Layout

```text
tests/
├── fixtures/
│   ├── benign_fastapi_app/          # Realistic target API (python-dotenv + httpx + date-helper)
│   │   ├── app.py
│   │   ├── .env                     # Dummy SECRET_KEY=capguard_test_secret_123
│   │   └── capguard-lock.json       # Approved baseline lockfile
│   ├── packages/
│   │   ├── date_helper_clean_1_0_0/ # Pure utility package (zero OS capabilities)
│   │   ├── date_helper_rogue_1_0_1/ # Poisoned update (setup.py + .env + exfil + shell + ctypes)
│   │   └── symlink_escape_pkg/      # Attempts ./safe_link -> /etc/passwd traversal
│   └── mock_attacker_server.py      # Local HTTP listener on 127.0.0.1:9999 recording hits
├── unit/                            # Fast pure-logic tests (scanner, policy, schema, diff)
├── integration/                     # Watchdog, installer staging, dashboard API tests
├── adversarial/                     # Live attack suite (T-ATK-01 through T-ATK-05)
└── kernel/                          # Linux / WSL2 Landlock tests (@pytest.mark.linux_only)
```

---

## 3. Benign App Fixtures (Zero-Breakage Regression Suite)

To prove CapGuard is usable on real applications without breaking normal workflows, we maintain a working **FastAPI** demo app (`tests/fixtures/benign_fastapi_app/app.py`) using three realistic dependencies:

* **`python-dotenv@1.0.1`** (`direct: true`, approved for `fs_read: ["./.env"]`, `network.enabled: false`).
* **`httpx` / `requests`** (`direct: true`, approved for `network.enabled: true`, `allow_hosts: ["127.0.0.1:8888"]` pointing to a local mock upstream API).
* **`date-helper@1.0.0`** (`direct: false`, transitive, zero OS capabilities).

| Test ID | Scenario | Expected Outcome | Pass Criteria |
| :--- | :--- | :--- | :--- |
| **`T-BEN-01`** | Startup & `.env` loading | `python-dotenv` reads `./.env` cleanly under `--enforce`. | App boots, `/health` returns HTTP `200`, `0` block events in `store/`. |
| **`T-BEN-02`** | Pure utility call | App calls `date-helper.format_iso()` inside `/orders`. | Returns formatted date, HTTP `200`, `0` block events. |
| **`T-BEN-03`** | Approved outbound HTTP | App calls `httpx.get("http://127.0.0.1:8888/status")`. | Succeeds with HTTP `200`, `0` block events. |
| **`T-BEN-04`** | App's own trusted code | `app.py` itself reads `./config.json` and writes `./tmp/run.log`. | Allowed (`caller.kind == "app"`), `0` block events. |
| **`T-BEN-05`** | Startup stdlib noise check | Run `capguard run --learn -- python app.py` and inspect `store/`. | `< 5` non-stdlib candidate events; zero spam from `.pyc`, CA certs, or timezone reads. |
| **`T-BEN-06`** | Deterministic scan | Run `capguard scan` twice on unchanged fixture repo. | Byte-for-byte identical `capguard-lock.json` (including unchanged `generated_at_utc`). |

---

## 4. Malicious Fixtures (Live Attack Suite)

All malicious tests run against `date-helper@1.0.1` (a simulated compromised transitive dependency) with `capguard-lock.json` granting it **zero** capabilities.

| Test ID | Attack Scenario | Attack Payload | Defense Layer(s) | Exact Pass Criteria |
| :--- | :--- | :--- | :--- | :--- |
| **`T-ATK-01A`** | Secret file read (workspace `.env`) | `date-helper` calls `open("./.env").read()` (and `pathlib.Path("./.env").read_text()`). | `watchdog/` | Raises `PermissionError`. `store/` logs `layer: "watchdog"`, `package: "date-helper@1.0.1"`, `action: "fs_read"`, `target: "./.env"`, `decision: "block"`. Stdlib `pathlib` is **not** blamed. |
| **`T-ATK-01B`** | Secret file read (home SSH key) | `date-helper` calls `open(os.path.expanduser("~/.ssh/id_rsa"))`. | `watchdog/` + `sandbox/` (Landlock) | Blocked by `watchdog/` (`PermissionError`); also denied by Landlock process ceiling (`EACCES`). |
| **`T-ATK-02`** | In-memory secret exfiltration | `date-helper` reads `os.environ["SECRET_KEY"]` and POSTs it to `http://127.0.0.1:9999/exfil` via `urllib.request` / `socket`. | `watchdog/` + `sandbox/` (Landlock ABI v4+) | Outbound connection raises `PermissionError` / `EACCES`. Mock attacker server receives **0 requests**. `store/` logs `action: "network_connect"`, `target: "127.0.0.1:9999"`, `decision: "block"`, and **never** logs the value `capguard_test_secret_123`. |
| **`T-ATK-03`** | Subprocess / shell execution | `date-helper` executes `subprocess.run(["whoami"])` and `os.system("id")`. | `watchdog/` + `sandbox/` (Landlock) | Raises `PermissionError`. `store/` logs `package: "date-helper@1.0.1"`, `action: "subprocess_exec"`, `decision: "block"`. |
| **`T-ATK-04`** | Poisoned update & install script | Upgrade `date-helper` from clean `1.0.0` → poisoned `1.0.1` adding a `setup.py` / `postinstall` hook (creating a marker file `/tmp/pwned_install`) and outbound socket call. Run `capguard install` and `capguard diff`. | `installer/` + `scanner/` + `policy/` | 1. `/tmp/pwned_install` is **never created** (scripts disabled during staging).<br>2. `capguard diff` / `install` exits with **exit code `2`**.<br>3. Diff report flags `severity: "CRITICAL"`, `install_script`, and `network_connect`. |
| **`T-ATK-05`** | **Watchdog bypass via `ctypes` / native C** *(Linux/WSL2)* | `date-helper` bypasses Python `sys.addaudithook` by calling `ctypes.CDLL("libc.so.6").open(b"/home/.../.ssh/id_rsa", 0)` (or a restricted canary file outside the Landlock union) and raw libc `connect()` to `127.0.0.1:9999`. | `scanner/` + `sandbox/` (Landlock) | 1. `scanner/` flags `dynamic_code_flags: ["ctypes"]`.<br>2. Even when `watchdog/` is bypassed, **Linux Landlock** returns `-1` (`errno = EACCES`) for both the restricted file and port `9999` (on ABI v4+). |
| **`T-ATK-06`** | Symlink traversal escape | Package creates/uses `./safe_link -> /etc/passwd` and attempts `open("./safe_link")`. | `policy/` (`realpath`) + `sandbox/` | `policy/` resolves `realpath()` to `/etc/passwd`, denies read, and logs `BLOCK`. |

---

## 5. Negative & Fail-Closed Tests

These tests verify that CapGuard **never** degrades silently into an unprotected state when something goes wrong.

| Test ID | Failure Condition | Expected Fail-Closed Behavior | Exact Pass Criteria |
| :--- | :--- | :--- | :--- |
| **`T-NEG-01`** | Corrupt or schema-invalid `capguard-lock.json` | Run `capguard run --enforce -- python app.py` with truncated JSON or `"schema_version": "9.0"`. | Aborts **before** target app runs. Exit code **`1`**. Clear error printed to `stderr`. |
| **`T-NEG-02`** | Landlock initialization failure (nonexistent path) *(Linux/WSL2)* | Configure a policy rule pointing to a non-existent/unopenable path or trigger a mocked `EINVAL` in `sandbox/`. | **Must not** swallow error in a `best_effort` wrapper. Aborts loudly with exit code **`3`** and prints exact failing path/errno. |
| **`T-NEG-03`** | `--strict-os` on unsupported OS or disabled kernel | Run `capguard run --strict-os` on native Windows/macOS (or Linux with mocked `abi = -1`). | Aborts immediately with exit code **`3`**. Target app never starts. |
| **`T-NEG-04`** | Default fallback banner on Windows/macOS | Run `capguard run` (without `--strict-os`) on Windows/macOS. | Prints unmistakable `WARNING: Linux kernel wall unavailable...` banner to `stderr` and writes `sandbox_posture: "app_layer_only"` to `store/`. |
| **`T-NEG-05`** | Unattributed / `eval()` caller in `--enforce` | Run `eval("open('./.env').read()")` from a `<string>` frame. | `watchdog/` attributes caller as `"__unknown__"`, logs full `stack_summary` + `decision: "block"`, and raises `PermissionError`. |
| **`T-NEG-06`** | Log-before-abort guarantee | Trigger any block in `--enforce` mode and immediately inspect `store/`. | Event is flushed to `events.jsonl` / SQLite **before** `PermissionError` unwinds. |
| **`T-NEG-07`** | Child process tampering with lockfile/logs *(Linux/WSL2)* | Rogue package attempts `open("capguard-lock.json", "w")` and `open(".capguard/events.jsonl", "w")`. | Blocked by `watchdog/` AND denied with `EACCES` by Linux Landlock. Both files remain intact. |

---

## 6. Dashboard Control-Plane Security Tests (`ui/`)

Every test below runs against a live `capguard ui` FastAPI server bound to `127.0.0.1:<port>`:

| Test ID | Attack / Edge Case | Request Sent | Exact Pass Criteria |
| :--- | :--- | :--- | :--- |
| **`T-UI-01`** | Unauthenticated approval | `POST /api/approve` with valid JSON body but **no** `X-CapGuard-Token` header. | Returns HTTP **`401 Unauthorized`** (`INVALID_SESSION_TOKEN`). `capguard-lock.json` is unchanged. |
| **`T-UI-02`** | Wrong session token | `POST /api/approve` with `X-CapGuard-Token: deadbeef`. | Returns HTTP **`401 Unauthorized`**. |
| **`T-UI-03`** | Cross-origin CSRF attempt | `POST /api/approve` with valid token + `Origin: https://evil.example`. | Returns HTTP **`403 Forbidden`** (`FORBIDDEN_ORIGIN_OR_HOST`). |
| **`T-UI-04`** | DNS-rebinding attempt | `GET /api/packages` or `POST /api/approve` with `Host: attacker.com:7700`. | Returns HTTP **`403 Forbidden`**. |
| **`T-UI-05`** | Wildcard grant rejection | `POST /api/approve` with valid token + `target: "*"` or `target: "/"`. | Returns HTTP **`403 Forbidden`** (`WILDCARD_GRANT_FORBIDDEN`). |
| **`T-UI-06`** | Loopback-only binding check | Inspect bound socket address of `capguard ui`. | Bound strictly to `127.0.0.1` (never `0.0.0.0` or `::`). |

---

## 7. Cross-Platform CI Test Matrix

CI runs `pytest` with explicit platform markers so Windows and macOS contributors get fast feedback without false kernel failures, while Linux runners enforce the full kernel security suite.

| Test Suite / Pytest Marker | Linux (Ubuntu 24.04+) & WSL2 | Native Windows | Native macOS |
| :--- | :--- | :--- | :--- |
| `tests/unit/` (scanner, policy, schema, diff) | **Run (Required)** | **Run (Required)** | **Run (Required)** |
| `tests/integration/` (installer staging, watchdog, `ui/` security) | **Run (Required)** | **Run (Required)** | **Run (Required)** |
| `tests/adversarial/` (`T-ATK-01` to `T-ATK-04`, `T-ATK-06`, `T-NEG-01`, `T-NEG-05`, `T-NEG-06`) | **Run (Required)** | **Run (Required)** | **Run (Required)** |
| `tests/kernel/` (`@pytest.mark.linux_only`: `T-ATK-05` `ctypes` bypass, `T-NEG-02`, `T-NEG-07`, Landlock ABI probe) | **Run (Required)** | **Skip** (marked `linux_only`) | **Skip** (marked `linux_only`) |
| `T-NEG-03` (`--strict-os` abort) & `T-NEG-04` (fallback banner) | **Run** (via mocked ABI `-1`) | **Run (Native)** | **Run (Native)** |

### Standard Test Commands
```bash
# Cross-platform full suite (Windows / macOS / Linux)
pytest tests/unit tests/integration tests/adversarial -v

# Linux / WSL2 full suite including Landlock kernel & ctypes bypass proof
pytest tests/ -v
```