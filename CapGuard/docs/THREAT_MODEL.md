# CapGuard — Threat Model & Security Invariants

> **Document Purpose:** Adversarial security specification for human engineers and AI coding agents (`agy` / Antigravity). Defines exactly what CapGuard stops, what it cannot stop, and how every layer must fail safely.
> **Alignment:** Strictly scoped to `PRD.md` and `ARCHITECTURE.md` (100% local CLI + app-level watchdog + Linux Landlock ceiling + `127.0.0.1` dashboard).

---

## 1. Protected Assets

| Asset Category | Concrete Examples | Impact if Compromised | Default CapGuard Posture |
| :--- | :--- | :--- | :--- |
| **Local Secret & Credential Files** | `.env`, `.env.*`, `~/.ssh/*`, `~/.aws/*`, `.pypirc`, `.npmrc`, OS keyrings/credential stores | Full cloud account takeover, repo/package hijacking, production DB breach. | **CRITICAL — Deny by default.** Never granted to third-party packages unless explicitly scoped and approved for a specific `name@version` (e.g., `python-dotenv` reading `./.env`). Excluded from Landlock process union unless required by an approved package. |
| **In-Memory Environment Secrets** | `os.environ` (Python), `process.env` (Node.js) holding API keys, DB URLs, JWT secrets | Silent credential theft without touching disk; bypasses file-only blocks. | **HIGH — Monitor & block exfiltration.** Flagged in `watchdog/` (`env_read` where observable) and neutralized by blocking unauthorized outbound `network` calls from untrusted packages. |
| **Outbound Network Destinations** | Arbitrary TCP/HTTP/HTTPS/DNS endpoints, attacker C2 servers, reverse shells | Data exfiltration of secrets/PII, remote command-and-control channel. | **HIGH — Deny by default** for third-party packages in `watchdog/`. Process-wide TCP ports restricted by Landlock ABI v4+ on Linux/WSL2. |
| **Subprocess & Command Execution** | `os.system`, `subprocess.*`, `child_process.exec/spawn`, `/bin/sh`, `cmd.exe`, PowerShell | Arbitrary OS command execution, persistence, lateral movement, bypassing language hooks. | **CRITICAL — Deny by default** for third-party packages in `watchdog/`. Restricted via Landlock execute rules on Linux/WSL2. |
| **CapGuard's Own Integrity** | `capguard-lock.json`, `.capguard/events.jsonl` (or SQLite `store/`), `ui/` local control plane | Attacker disables firewall rules, erases forensic evidence, or self-approves permissions. | **CRITICAL — Isolated from target process.** Lockfile and `store/` directory are never writable by the sandboxed child process. `ui/` is loopback-only and token-gated. |

---

## 2. Trust Boundary Diagram

```text
+======================================================================================+
| ZONE 1: TRUSTED ZONE                                                                 |
|  - Human Developer (reviews diffs, runs `capguard approve`, verifies `ui/`)          |
|  - Linux Kernel (PR_SET_NO_NEW_PRIVS + Landlock ruleset applied BEFORE target code)  |
|  - `capguard` Parent CLI Process (owns `store/` write handle & `capguard-lock.json`) |
|  - `capguard-lock.json` (read-only to target; atomically written only by parent/ui)  |
+==========================================+===========================================+
                                           |
     [Crossing A: Pre-exec Sandbox Setup]  |  [Crossing B: Append-Only Pipe FD]
     Landlock + NO_NEW_PRIVS locked in     |  One-way JSONL event stream only
                                           v
+======================================================================================+
| ZONE 2: SEMI-TRUSTED ZONE (Same OS Memory Space as Target App)                       |
|  - Target App's Own Source Code (trusted workspace files)                            |
|  - `watchdog/` Runtime Hooks:                                                        |
|      * Python: `sys.addaudithook()` + stack-frame package resolver                   |
|      * Node.js: `--import` preload hooks / `--permission` / `AsyncLocalStorage`      |
|  *WARNING: Shares address space with Zone 3; vulnerable to native/C-level bypass.*   |
+==========================================+===========================================+
                                           |
     [Crossing C: Module Import / Call]    |  [Crossing D: Staged Install Boundary]
     Third-party code invokes stdlib/OS    |  `installer/` runs with scripts disabled
                                           v
+======================================================================================+
| ZONE 3: UNTRUSTED ZONE                                                               |
|  - Third-Party `pip` / `npm` Packages (direct & transitive dependencies)             |
|  - Package Install Scripts (`setup.py`, `preinstall`, `install`, `postinstall`)      |
|  - Untrusted Incoming Web / API Requests processed by the target application         |
+======================================================================================+
```

---

## 3. Named Threat Actors & Concrete Attack Scenarios

### Scenario 1: Compromised Transitive Helper Library
* **Narrative:** A nested utility package (e.g., `fast-date-helper@1.2.1`) is hijacked. It silently reads `./.env` or `~/.ssh/id_rsa` either at module import time or lazily inside a normal formatting function.

| Attack Vector | Defense Layer | Expected Outcome | Known Residual Risk |
| :--- | :--- | :--- | :--- |
| Transitive package reads `./.env` via `open()` / `pathlib` / `fs.readFileSync` | `scanner/` (`diff`) + `watchdog/` | `capguard diff` flags new `fs_read` before run. At runtime, `watchdog/` walks past stdlib frames, attributes call to `fast-date-helper@1.2.1`, logs `BLOCK` to `store/`, and raises `PermissionError` / `EACCES`. | If attacker uses heavy obfuscation, `scanner/` may miss it statically; runtime `watchdog/` still catches it. |
| Transitive package reads `~/.ssh/id_rsa` | `watchdog/` + `sandbox/` (Landlock) | Blocked by `watchdog/` first; even if `watchdog/` is bypassed, Linux Landlock denies `~/.ssh` at the kernel level (`EACCES`). | On native Windows/macOS, only `watchdog/` is active (no Landlock fallback). |

### Scenario 2: Malicious Install-Time Script
* **Narrative:** An attacker publishes a poisoned update containing a malicious `setup.py` (Python sdist) or `postinstall` script (npm) that executes during package installation—before the application ever starts.

| Attack Vector | Defense Layer | Expected Outcome | Known Residual Risk |
| :--- | :--- | :--- | :--- |
| Malicious `postinstall` or `setup.py` triggered during `capguard install` | `installer/` + `scanner/` | `installer/` fetches/unpacks with lifecycle scripts disabled (`--ignore-scripts` / staging), runs `scanner/`, detects `install_scripts_detected: true` and/or capability jumps, and pauses with exit code `2` for human review. | If the developer bypasses CapGuard and runs raw `npm install` or `pip install`, CapGuard is not in the path and cannot stop it. |

### Scenario 3: Already-Loaded Secret Exfiltration
* **Narrative:** The app legitimately uses `python-dotenv` at startup, loading `API_KEY` into `os.environ` / `process.env`. A compromised helper never touches `.env` on disk; instead, it reads `os.environ["API_KEY"]` in memory and POSTs it to an attacker server via `urllib`, `requests`, `fetch`, or raw sockets.

| Attack Vector | Defense Layer | Expected Outcome | Known Residual Risk |
| :--- | :--- | :--- | :--- |
| Reading `os.environ` / `process.env` and exfiltrating over HTTP/TCP | `watchdog/` + `sandbox/` (Landlock ABI v4+) | `watchdog/` attributes the outbound socket/HTTP call to the helper package, logs `BLOCK`, and raises `PermissionError` / `EACCES`. If the port is outside the process union, Landlock ABI v4+ also blocks `connect()` in kernel space. | Node.js `--permission` does not block `process.env` reads; if the compromised package *already* has approved `network: true` to a shared port (e.g., `443`), Landlock alone cannot distinguish legitimate vs. exfiltration HTTPS traffic on that port. |

### Scenario 4: App-Level Hook Evasion
* **Narrative:** A sophisticated malicious package attempts to evade `watchdog/` by invoking `ctypes`, loading a compiled C/C++/`.node` native extension, spawning `/bin/sh` via subprocess, or monkey-patching `sys`, `logging`, or `fs`.

| Attack Vector | Defense Layer | Expected Outcome | Known Residual Risk |
| :--- | :--- | :--- | :--- |
| `ctypes` / compiled C/C++/`.node` addon calling `open()` or `connect()` directly | `scanner/` + `sandbox/` (Landlock) | `scanner/` flags `dynamic_code_flags: ["ctypes"]` during scan. At runtime, native code bypasses `watchdog/`, but **Linux Landlock** enforces the process-wide ceiling—blocking `~/.ssh`, `~/.aws`, and unauthorized TCP ports with `EACCES`. | Native code can still read files that *are* in the process-wide Landlock union (e.g., `./.env` if `python-dotenv` needed it) and connect to ports in the process union. |
| Spawning `/bin/sh` or `cmd.exe` via `subprocess` / `child_process` | `watchdog/` + `sandbox/` (Landlock) | `watchdog/` blocks `subprocess.Popen` / `os.system` for untrusted packages. Landlock denies execution of binaries outside explicitly permitted paths. | On native Windows/macOS, native C addons calling OS APIs directly can bypass `watchdog/`. |
| Monkey-patching `logging` or `watchdog` internals | `watchdog/` + `store/` (Pipe FD) | `watchdog/` holds private closure references to the pre-opened `store/` pipe FD and policy object rather than relying on mutable global `logging` handlers. | Inside the same Python/Node memory space, a determined attacker with `ctypes` memory-write access can tamper with interpreter memory (see Section 4). |

### Scenario 5: Tampering With CapGuard Itself
* **Narrative:** A compromised package attempts to truncate `.capguard/events.jsonl` or rewrite `capguard-lock.json` to grant itself permissions; or a malicious website open in the developer's browser tries to hit `http://127.0.0.1:7700/api/approve` via CSRF or DNS rebinding.

| Attack Vector | Defense Layer | Expected Outcome | Known Residual Risk |
| :--- | :--- | :--- | :--- |
| Compromised package tries to overwrite `capguard-lock.json` or truncate `store/` logs | `sandbox/` (Landlock) + `store/` (Parent Pipe) | Target process has **zero** filesystem write access to `capguard-lock.json` and `.capguard/`. Logs flow one-way through a pre-opened pipe FD to the trusted parent process. | On native Windows/macOS (without Landlock), filesystem write isolation relies on `watchdog/` soft-blocking. |
| Malicious browser tab attempts CSRF or DNS-rebinding attack against `capguard ui` | `ui/` Hardening (Loopback + Token + `Host`/`Origin` checks) | FastAPI rejects any request with a non-loopback `Host` header, cross-origin `Origin` header, or missing/invalid `X-CapGuard-Token` header (`401`/`403`). | Malware already running outside CapGuard as the developer's OS user can read the terminal/process args or edit `capguard-lock.json` directly (out of scope for a local dev tool). |

---

## 4. Honest Platform Limitations (Mandatory Engineering Guardrails)

Every engineer and coding AI working on CapGuard **must** respect these platform realities and never fabricate impossible claims in code, docs, or UI banners:

1. **Python PEP 578 (`sys.addaudithook()`) & PEP 551:**
   * Audit hooks registered after interpreter startup are designed for **auditing, telemetry, and policy attribution**—not as a standalone, unbreakable security sandbox—because they operate on a denylist/observation model inside shared process memory.
   * Per **PEP 551**, CapGuard must **never** claim to be an "unbreakable Python sandbox" inside Python itself.
   * **Mandatory Rule:** Always log the audit/block event to `store/` *before* raising `PermissionError` or aborting so blocks never turn into silent, undebuggable crashes.
2. **Landlock Granularity (Process-Wide vs. Per-Package):**
   * Linux Landlock restricts an entire OS process/thread tree, **not** individual imported Python modules or JavaScript functions sharing one interpreter.
   * Therefore, `sandbox/` strictly enforces the **process-wide ceiling** (union of approved capabilities), while `watchdog/` enforces **per-package** rules inside that ceiling.
3. **Static AST Scanner Blind Spots:**
   * Static AST / Tree-sitter analysis (`scanner/`) is a best-effort baseline estimate. It is blind to heavy obfuscation, `eval()`/`exec()`, dynamic `getattr(__builtins__, ...)`, computed property access (`obj["ev" + "al"]`), and compiled native binaries.
   * Dynamic/obfuscated constructs must be surfaced in `dynamic_code_flags`, and **runtime enforcement is mandatory**.
4. **OS Parity Limits:**
   * Native **Windows** (outside WSL2) and **macOS** do not have Linux Landlock kernel backing. On these platforms, CapGuard operates in **app-layer attribution/soft-blocking mode only** and must print an unmistakable startup warning (or abort with exit code `3` when `--strict-os` is passed).
   * Even on Linux/WSL2, **UDP filtering** requires Landlock ABI v10+ and **abstract UNIX socket/signal scoping** requires ABI v6+ (Linux 6.12+); `sandbox/` must never claim enforcement for features unsupported by the probed kernel ABI.

---

## 5. Localhost Dashboard & Control-Plane Security (`ui/`)

Because `capguard ui` can modify `capguard-lock.json`, it is a privileged local control plane and must enforce all four hardening controls:

1. **Loopback-Only Binding:** FastAPI **must** bind strictly to `127.0.0.1` (default port `7700`, TBD). Binding to `0.0.0.0` or `::` is strictly forbidden.
2. **Per-Session Random Auth Token:** On startup, `capguard ui` generates a 32-byte cryptographically random token (`secrets.token_hex(32)`), prints the one-time launch URL to stdout, and requires the `X-CapGuard-Token` header on all state-mutating endpoints (`POST /api/approve`, `POST /api/reject`). Missing or mismatched tokens must return HTTP `401 Unauthorized`.
3. **CSRF, CORS & DNS-Rebinding Protection:**
   * **Strict `Host` Header Validation:** Middleware must reject any HTTP request whose `Host` header is not exactly `127.0.0.1:<port>` or `localhost:<port>` with HTTP `403 Forbidden` (defeating DNS-rebinding attacks).
   * **Strict CORS & `Origin` Check:** Configure CORS strictly to `http://127.0.0.1:<port>` (never `*`). Reject any mutating request carrying a mismatched `Origin` or `Referer` header.
   * **No Cookie-Only Auth:** Rely on the explicit `X-CapGuard-Token` request header (or `SameSite=Strict` if cookies are ever introduced) so cross-site browser requests cannot trigger approvals.
4. **Scoped Atomic Writes Only:** `POST /api/approve` must reject wildcard (`*`) capability grants, validate exact `name@version` scoping via `policy/`, write to a temp file, `fsync()`, and atomically swap via `os.replace()`.

---

## 6. Security Invariants Checklist (For Coding AIs & Code Reviews)

Every PR touching `scanner/`, `installer/`, `policy/`, `watchdog/`, `sandbox/`, `store/`, or `ui/` must satisfy all 10 invariants:

1. **Fail-Closed on Unknown Callers:** In `--enforce` mode, any unattributed caller (`eval`, `<string>`, stripped native frame) must be logged with its full stack and **blocked**—never defaulted to `"app"`.
2. **Log Before Abort:** `watchdog/` must write and flush the alert event to `store/` *before* raising `PermissionError` / `EACCES`.
3. **Never Weaken Landlock Silently:** Never wrap `landlock_create_ruleset()`, `landlock_add_rule()`, or `landlock_restrict_self()` in a silent `best_effort` catch block. Any unexpected kernel error must abort loudly with exit code `3`.
4. **Enforce Kernel Wall Before Target Code:** `PR_SET_NO_NEW_PRIVS` and `landlock_restrict_self()` must complete *before* any target application or third-party module is imported or executed.
5. **Lockfile & Logs Unwritable by Child:** The sandboxed target process must never receive filesystem write permissions to `capguard-lock.json` or `.capguard/`.
6. **Canonical Path Resolution Against Symlinks:** Policy filesystem checks must resolve symlinks via `os.path.realpath()` on target paths to prevent prefix/symlink bypasses (e.g., `./safe_link -> /etc/passwd` or `startswith("/app")` matching `"/app2"`).
7. **No Wildcard Approvals:** `capguard approve` and `POST /api/approve` must reject blanket `*` grants and bind every approval to an exact `name@version`.
8. **Scripts Disabled Before Install Scan:** `installer/` must never execute `setup.py` or npm lifecycle scripts prior to completing `scanner/` + `policy/` diff checks.
9. **Loopback & Token Gate on `ui/`:** `ui/` must refuse to bind to `0.0.0.0`, validate `Host` headers against DNS rebinding, and require `X-CapGuard-Token` on all mutating routes.
10. **Honest Posture Reporting:** Startup banners and `store/` metadata must accurately reflect the probed Landlock ABI (or `"app_layer_only"` on Windows/macOS)—never reporting kernel protection as active when degraded.