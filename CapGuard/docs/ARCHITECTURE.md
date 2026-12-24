# CapGuard — System Architecture Specification

> **Document Purpose:** Implementation-ready technical architecture for CapGuard.
> **Primary MVP Target:** Python-first (`3.11+`), with Node.js (`22+`) compatibility interfaces defined where applicable.
> **CLI Entry Points (`pyproject.toml`):** `capguard` invokes the Phase 7 remote inspection client (`remote/client.py`); `capguard-local` invokes the Phase 1–6 local CLI (`cli.py`); `capguard-controller` runs the remote inspection service (`remote/service.py`).

---

## 1. High-Level Architecture & Module Boundaries

### 1.1 System Interaction Diagram

```text
====================================================================================
  1. BUILD / INSTALL TIME (CLI: capguard-local scan | install | diff)
====================================================================================
  [Developer / CI]
         │
         ▼
  ┌──────────────┐     stages w/ scripts off     ┌───────────────┐
  │  installer/  │ ────────────────────────────► │  Temp Staging │
  └──────┬───────┘                               └───────┬───────┘
         │ invokes static scan                           │ source files
         ▼                                               ▼
  ┌──────────────┐     candidate capabilities    ┌───────────────┐
  │   scanner/   │ ────────────────────────────► │    policy/    │
  └──────────────┘                               │ (diff & lock) │
                                                 └───────┬───────┘
                                                         │ reads/writes
                                                         ▼
                                                [capguard-lock.json]

====================================================================================
  2. RUNTIME (CLI: capguard-local run [--learn|--warn|--enforce] [--strict-os] -- <cmd>)
====================================================================================
  [capguard-local CLI Parent]
         │
         ├── 1. Load & validate [capguard-lock.json] via policy/
         ├── 2. Open append-only IPC pipe / pre-opened FD to store/
         ├── 3. Probe kernel ABI & apply process-wide Landlock via sandbox/
         └── 4. Bootstrap target runtime with watchdog/ BEFORE user code loads
                                │
                                ▼
  ┌──────────────────────────────────────────────────────────────────────────┐
  │  TARGET APP PROCESS (Hard OS Ceiling: Linux Landlock + NO_NEW_PRIVS)     │
  │                                                                          │
  │  [App Code (Trusted)] ──► [3P Pkg (Untrusted)] ──► [OS / Stdlib Call]    │
  │                                                           │              │
  │                                                  1. watchdog/ hook       │
  │                                                  (stack attribution +    │
  │                                                   per-package check)     │
  │                                                           │              │
  │                                                  2. Linux Kernel         │
  │                                                  (Landlock ceiling)      │
  └───────────────────────────────────────────────────────────┬──────────────┘
                                                              │ pre-opened FD / pipe
                                                              ▼
                                                  ┌────────────────────┐
                                                  │       store/       │
                                                  │ (JSONL / SQLite)   │
                                                  └─────────▲──────────┘
                                                            │ read-only query
====================================================================================
  3. INSPECTION TIME (CLI: capguard-local ui -> http://127.0.0.1:7700)
====================================================================================
  [Local Browser] ◄── 127.0.0.1 + Session Token ──► ┌──────────────────┐
                                                    │       ui/        │
                                                    │ (FastAPI + React)│
                                                    └────────┬─────────┘
                                                             │ atomic scoped write
                                                             ▼
                                                    [capguard-lock.json]
```

### 1.2 Module Boundaries & Public Interfaces

Every directory below is a strict boundary. Cross-module imports outside the declared **Allowed Dependencies** are forbidden.

| Module | Responsibility | Public Interface (Inputs → Outputs) | Allowed Dependencies | Forbidden Dependencies |
| :--- | :--- | :--- | :--- | :--- |
| **`scanner/`** | Static AST / Tree-sitter code analyzer that extracts capability signals (`fs`, `net`, `env`, `subprocess`, `dynamic_code`, `install_scripts`) without executing target code. | `scan_package(pkg_path: Path, ecosystem: str) -> CandidateCapabilities`<br>`scan_project(root: Path) -> dict[PkgId, CandidateCapabilities]` | Stdlib (`ast`, `pathlib`), optional `tree-sitter` | `sandbox/`, `watchdog/`, `store/`, `ui/`, `installer/` |
| **`installer/`** | Isolated staging wrapper that fetches packages with lifecycle scripts disabled (`--ignore-scripts` / wheel-only or unpack-only), invokes `scanner/`, and diffs against `policy/` before promoting. | `stage_and_check(pkg_spec: str, lock_path: Path) -> InstallPlan`<br>`promote_staged(plan: InstallPlan, approved: bool) -> ExitCode` | `scanner/`, `policy/`, `store/` | `sandbox/`, `watchdog/`, `ui/` |
| **`policy/`** | Canonical owner of `capguard-lock.json`: schema validation, deterministic sorting, scoped path/host matching, permission-jump diffing, `--learn` rule merging, and atomic file updates. | `load_lockfile(path: Path) -> PolicySet`<br>`evaluate(policy: PolicySet, caller: Attribution, action: Action, target: str) -> Decision`<br>`diff_policies(old: PolicySet, new: PolicySet) -> DiffReport`<br>`approve_rule(path: Path, pkg: PkgId, rule: ScopedRule) -> None` | Stdlib (`json`, `os`, `pathlib`) | `scanner/`, `installer/`, `watchdog/`, `sandbox/`, `ui/` |
| **`watchdog/`** | Runtime hook bootstrapper (`sys.addaudithook` for Python; `--import` / preload shim + `--permission` telemetry for Node.js) and stack-frame package resolver. | `install_hooks(policy: PolicySet, mode: RunMode, emitter: EventEmitter) -> None`<br>`resolve_caller(frames: list[Frame]) -> Attribution` | `policy/`, `store/` (emitter interface only) | `scanner/`, `installer/`, `sandbox/`, `ui/` |
| **`sandbox/`** | Runtime OS/kernel capability & Landlock ABI probe, process-wide ruleset builder (union of allowed capabilities), and syscall enforcer (`PR_SET_NO_NEW_PRIVS` + `landlock_restrict_self`). | `probe_os_capabilities() -> SandboxCapabilities`<br>`build_process_ceiling(policy: PolicySet, workspace: Path) -> LandlockSpec`<br>`apply_sandbox(spec: LandlockSpec, strict_os: bool) -> SandboxPosture` | `policy/` (read-only), OS syscalls / Rust helper | `scanner/`, `installer/`, `watchdog/`, `ui/` |
| **`store/`** | Append-only event log writer and read/query layer for runtime blocks, warnings, learned candidates, and posture banners. | `open_writer(log_path: Path) -> EventEmitter` (returns pre-opened FD/pipe wrapper)<br>`query_events(filters: EventFilter) -> list[AlertEvent]` | Stdlib (`json`, `os`, `sqlite3`) | `scanner/`, `installer/`, `policy/`, `watchdog/`, `sandbox/`, `ui/` |
| **`ui/`** | Local FastAPI backend + React frontend bound strictly to `127.0.0.1` for inspecting packages, reviewing permission diffs, streaming live alerts, and applying token-authenticated scoped approvals. | HTTP API on `127.0.0.1:<port>` (`GET /api/packages`, `GET /api/diffs`, `GET /api/alerts`, `POST /api/approve`) | `policy/`, `store/`, `sandbox/` (`probe_os_capabilities` only) | `scanner/`, `installer/`, `watchdog/` |
| **`remote/`** | Phase 7 remote inspection client (`client.py`), HTTP/SSE controller (`service.py`), engine (`engine.py`), Docker container pool (`containers.py`), and disposable worker (`worker.py`, `observe.py`). | `capguard` (`client:main`), `capguard-controller` (`service:main`) over `127.0.0.1:7790` (SSE + Bearer token) | `installer/staging.py`, `policy/`, `scan_lock.py` | `watchdog/`, `sandbox/`, `ui/` |

### 1.3 Phase 7 Remote Inspection Flow (`remote/` + `deployment/inspection.Dockerfile`)

```text
  [capguard CLI (client.py)]
         │  HTTPS/HTTP + Bearer token (127.0.0.1:7790, SSE progress stream)
         ▼
  [capguard-controller (service.py / engine.py)]
         ├──► [Docker Worker: registry]  (--network bridge, --read-only, non-root 65532:65532)
         │      Fetches wheel metadata/bytes from pypi.org & files.pythonhosted.org; verifies SHA-256
         │
         └──► [Docker Worker: offline]   (--network none, --read-only, --cap-drop=ALL, non-root 65532:65532)
                1. Runs stage_and_check() (static AST scan + diff against policy lockfile)
                2. Installs wheel with --no-index --no-deps --only-binary=:all: into /tmp/site
                3. Probes module import/reload under observe.py and emits typed Report verdict
```

> **Implementation Choice (TBD):**
> * **CLI Language:** **TBD** — *Recommended default:* Python (`typer` or `click`) for v1 MVP so CLI, AST scanner, and Python watchdog share one codebase.
> * **Landlock Enforcer:** **TBD** — *Recommended default:* Tiny Rust helper binary (`rust-landlock`) or pure-Python `ctypes` syscall wrapper (`syscall(444/445/446)`). Both expose the exact `sandbox/` interface above.
> * **Primary Event Store:** **TBD** — *Recommended default:* Append-only JSONL (`~/.capguard/events.jsonl` or `.capguard/events.jsonl`) for lock-free single-FD writes from inside Landlock, with optional SQLite indexing in `ui/` if query volume grows.

---

## 2. End-to-End Execution Sequence & Fail-Closed Guarantees

### 2.1 Strict Execution Sequence for `capguard run`

Every invocation of `capguard run [--learn|--warn|--enforce] [--strict-os] -- <target_cmd>` **must** execute in this exact order:

1. **CLI Argument & Mode Parse:** Parse flags (`mode` defaults to `enforce`; `strict_os` defaults to `false`), resolve workspace root, and locate `capguard-lock.json`.
2. **Policy Load & Schema Validation (`policy/`):**
   * Read and strictly validate `capguard-lock.json` against `schema_version: "1.0"`.
   * *Fail-closed rule:* If the lockfile is missing, unreadable, or fails schema validation in `enforce` mode, print a structured error to `stderr` and **abort immediately with exit code `1`**.
3. **Internal Descriptor Pre-Opening (`store/`):**
   * Open the append-only log target (or create an OS pipe to a trusted parent logger process—see Section 6.1) **before** applying any kernel restrictions.
   * Mark all internal management file descriptors as `O_CLOEXEC` unless explicitly passed as the single write-only event FD to the target runtime.
4. **OS & Kernel Capability Probe (`sandbox/`):**
   * Call `probe_os_capabilities()` to detect host OS, CPU architecture, and Linux Landlock ABI version.
   * Evaluate fallback rules (Section 5.3):
     * If `strict_os=true` and Landlock is unavailable or below the required minimum ABI → log posture error, print to `stderr`, and **abort immediately with exit code `3`**.
     * If `strict_os=false` and Landlock is unavailable → emit a loud, structured warning banner to `stderr` and record `sandbox_posture: "app_layer_only"` in `store/`.
5. **Process-Wide Ceiling Construction & Kernel Enforcement (`sandbox/`):**
   * Compute the **process-wide capability union** from `PolicySet` (all paths/ports legitimately needed by the app + approved packages + runtime stdlib/interpreter paths).
   * Call `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`.
   * Call `landlock_create_ruleset()`, add all permitted `landlock_add_rule()` entries (strictly scoped to probed ABI flags), and enforce via `landlock_restrict_self()`.
   * Close the ruleset file descriptor immediately.
   * *Invariant:* **Zero untrusted application or third-party dependency code has been imported or executed up to this point.**
6. **Watchdog Hook Registration (`watchdog/`):**
   * Inject the CapGuard bootstrapper into the target runtime *before* user code loads (e.g., Python `sitecustomize.py` / `PYTHONPATH` bootstrap calling `sys.addaudithook()`, or Node.js `--import` preload hook).
   * Freeze CapGuard's internal policy reference and event emitter handle inside the watchdog closure.
7. **Target Application Execution:**
   * Hand control to `<target_cmd>`.
   * Every intercepted sensitive call flows through `watchdog/` (log-before-abort in `enforce` mode) and then through the Linux kernel (Landlock enforces hard `EACCES`).
8. **Process Exit & Flush:**
   * Flush buffered events to `store/` and return the target process's exit code (or `1` if terminated by a fatal policy violation).

### 2.2 Fail-Closed Error Handling Rules

| Failure Condition | Required Behavior | Exit Code / Runtime Exception |
| :--- | :--- | :--- |
| Corrupt, missing, or schema-invalid `capguard-lock.json` | Abort startup immediately. Never fall back to "allow all." | Startup exit code **`1`** |
| `capguard diff` or `capguard install` detects unapproved permission jump | Pause/reject operation and print plain-English diff. | Startup exit code **`2`** |
| Landlock syscall fails (`ENOMEM`, `EINVAL`, invalid rule path, `EPERM`) when Landlock is expected | **Never swallow inside a silent `best_effort` wrapper.** Abort startup loudly with exact errno and failing path. | Startup exit code **`3`** |
| `--strict-os` set on Windows/macOS or kernel without Landlock | Abort startup loudly with OS/ABI diagnostic message. | Startup exit code **`3`** |
| `watchdog/` hook fails to register before user code loads | Abort startup immediately. Never run target code unmonitored. | Startup exit code **`1`** |
| Third-party package violates `policy/` in `--enforce` mode | **1. Emit alert event to `store/` first.**<br>**2. Print concise block message to `stderr`.**<br>**3. Raise runtime exception.** | Python: `PermissionError`<br>Node.js: `Error` (`code: 'EACCES'`) |
| Native C extension / `ctypes` bypasses `watchdog/` and hits restricted path/port | Linux kernel Landlock rejects syscall directly. | OS returns `EACCES` (and kernel audit log on ABI v7+) |

---

## 3. Process-Wide (Kernel) vs. Per-Package (Watchdog) Decision Matrix

### 3.1 Two-Layer Enforcement Model
Because Linux Landlock restricts an entire OS process/thread tree rather than individual imported modules sharing one interpreter, CapGuard separates enforcement into two complementary layers:
1. **Layer 1 — `watchdog/` (Per-Package Attribution & Soft Blocking):** Runs inside the interpreter, identifies *which* package initiated a call via stack inspection, and enforces individual package rules from `capguard-lock.json`.
2. **Layer 2 — `sandbox/` (Process-Wide Kernel Ceiling):** Computes the **union** of allowed capabilities across the app and all approved packages, then locks the OS process to that ceiling. Even if malicious code bypasses `watchdog/` (e.g., via `ctypes` or a native C addon), it cannot escape the process-wide Landlock ceiling.

### 3.2 Canonical Conflict-Resolution Matrix
**Scenario:**
* `python-dotenv@1.0.1` is **approved** for `fs_read: ["./.env"]`, `network: false`, `subprocess: false`.
* `date-helper@1.2.1` has **zero** file, network, or subprocess permissions.
* No package in the app is approved for `~/.ssh`, `~/.aws`, `/etc/shadow`, or outbound TCP to port `9999`.

| Caller | Action & Target | `watchdog/` Decision (Per-Package) | `sandbox/` Landlock Ceiling (Process-Wide) | Final Outcome |
| :--- | :--- | :--- | :--- | :--- |
| `python-dotenv` | `fs_read` `./.env` | **ALLOW** (matches scoped rule) | **PERMITS** `./.env` read-only (in process union) | **ALLOWED** |
| `python-dotenv` | `network` TCP `evil.example:443` | **BLOCK** (`network: false` for `python-dotenv`) | **DENIES** (if port not in union) or **PERMITS** (if another pkg uses `443`) | **BLOCKED by `watchdog/`** (`PermissionError`) |
| `date-helper` | `fs_read` `./.env` | **BLOCK** (`fs_read: []` for `date-helper`) | **PERMITS** `./.env` read-only (needed by `python-dotenv`) | **BLOCKED by `watchdog/`** (`PermissionError`) |
| `date-helper` (via `ctypes` bypass) | `fs_read` `~/.ssh/id_rsa` | *(Bypassed by native code)* | **HARD DENY** (`~/.ssh` not in process union) | **BLOCKED by Kernel** (`EACCES`) |
| `date-helper` (via `ctypes` bypass) | `network` TCP `127.0.0.1:9999` | *(Bypassed by native code)* | **HARD DENY** (port `9999` not in Landlock TCP ruleset, ABI v4+) | **BLOCKED by Kernel** (`EACCES`) |

### 3.3 Caller Trust-Boundary Decision Table

| Caller Category | `--learn` Mode | `--warn` Mode | `--enforce` Mode |
| :--- | :--- | :--- | :--- |
| **App's own source code** (trusted workspace files) | Allow (not logged as 3P candidate) | Allow | **Allow** (subject only to process-wide Landlock ceiling) |
| **Allowed 3P package** (action matches `capguard-lock.json`) | Allow | Allow | **Allow** |
| **Denied 3P package** (action not in package's lockfile entry) | Allow + record candidate in `store/` | Allow + log `WARN` event to `store/` & `stderr` | **Log `BLOCK` event first, then raise `PermissionError` / `EACCES`** |
| **Unknown / Unattributed caller** (`eval`, `<string>`, stripped native frame) | Allow + record `unknown` event with full stack in `store/` | Allow + log `WARN` (`unattributed`) | **Fail-closed: Log `BLOCK` with full stack, then raise `PermissionError` / `EACCES`** |

---

## 4. Stack-Frame Attribution Algorithm (`watchdog/`)

When an audit hook or wrapped API fires, `watchdog/` must deterministically identify the initiating caller without blaming standard library wrappers.

### 4.1 Step-by-Step Stack Walk Algorithm

```text
Input:  Current runtime call stack frames [F_0 (innermost / hook), F_1, ..., F_n (outermost / entrypoint)]
Output: Attribution { kind: "app" | "package" | "unknown", package_id: str | None, frame_path: str }
```

1. **Skip Hook & Runtime Internals:** Starting from `F_0`, discard all frames belonging to `capguard/watchdog/` itself and runtime bootstrap internals (e.g., Python `<frozen importlib._bootstrap>`, Node.js `node:internal/*`).
2. **Skip Standard Library Wrappers:** Discard frames whose resolved path falls inside the runtime's standard library directory (e.g., Python `sys.stdlib_module_names` / `sysconfig.get_path("stdlib")` such as `urllib`, `pathlib`, `socket`, `subprocess`; Node.js built-in modules).
   * *Why:* If `date-helper` calls `pathlib.Path(".env").read_text()`, blaming `pathlib` is useless—we must walk past `pathlib` to blame `date-helper`.
3. **Classify Remaining Frames (Innermost-Untrusted-Wins Rule):**
   * Walk from the first non-stdlib frame outward toward `F_n`.
   * Inspect each frame's file path against the **Package Resolver** (Section 4.2) and **App Workspace Root**.
   * **Rule A (Direct 3P Call):** The first non-stdlib frame belonging to a third-party package immediately attributes the call to that package (`kind: "package"`).
   * **Rule B (App Calls 3P):** If App Code calls `date-helper`, the stack is `[open, date-helper, app.py]`. Walking inward-to-outward hits `date-helper` first → attributed to `date-helper` (untrusted).
   * **Rule C (3P Invokes App Callback):** If `date-helper` invokes a callback defined in `app.py`, the stack is `[open, app.py, date-helper]`. The innermost non-stdlib frame is `app.py`, so we check if *any* untrusted 3P frame exists deeper in the stack; if `app.py` itself explicitly initiated the sensitive call, it is attributed to `app` (trusted), **unless** `strict_callback_taint` is enabled (Post-MVP).
   * **Rule D (Only App Frames):** If every non-stdlib frame belongs to the developer's workspace (excluding `site-packages` / `node_modules` / `.venv`), return `kind: "app"`.
4. **Unknown / Dynamic Fallback:** If the innermost non-stdlib frame has a synthetic filename (`<string>`, `<stdin>`, `evalmachine.<anonymous>`, stripped native frame) and cannot be mapped to a known workspace file or package, return `kind: "unknown"`.

### 4.2 Path-to-Package Resolution Rules (Edge Cases)

| Edge Case | Deterministic Resolution Rule |
| :--- | :--- |
| **Python `site-packages` / `dist-packages`** | Build an in-memory lookup map at startup using `importlib.metadata.distributions()`. Map every distribution's `files` (from `RECORD`) and `top_level.txt` directories to canonical `name@version`. This resolves mismatches where import name ≠ package name (e.g., `PIL/` → `pillow@10.4.0`, `dotenv/` → `python-dotenv@1.0.1`, `yaml/` → `pyyaml@6.0.2`). |
| **Node.js `node_modules` (nested & scoped)** | Match the **last** (innermost) occurrence of `/node_modules/` in the frame's normalized path. If the next segment starts with `@`, take two segments (`@org/pkg`); otherwise take one segment (`pkg`). Read that directory's `package.json` `version` (cached at startup) to form canonical `name@version`. |
| **Editable installs (`pip install -e .` / `.pth`)** | At startup, inspect `.dist-info/direct_url.json` (PEP 610) for `dir_info.editable == true` and `.pth` targets. Register those external directories in the package map *before* checking the generic workspace root so editable third-party packages are still attributed accurately. |
| **Symlinked virtualenvs & paths** | Preserve the **logical path** first when matching against `sys.prefix` / `.venv` (because symlinked venvs often point back to system Python binaries via `realpath`). Normalize via `os.path.realpath()` *only* when resolving policy filesystem targets (`fs_read` / `fs_write`) to defeat symlink traversal escapes (e.g., `./safe_link -> /etc/passwd`). |
| **Unknown / `eval()` / `<string>` frames** | Never guess or default to `"app"`. Return `kind: "unknown"` with the full serialized stack trace. In `--enforce` mode, **fail closed** (log + raise `PermissionError`). In `--learn` mode, allow and record an `unattributed_dynamic_call` event flagged for manual human inspection. |

---

## 5. OS Capability Matrix & Landlock ABI Negotiation (`sandbox/`)

### 5.1 Runtime ABI Probing
On Linux and WSL2, `sandbox/` **must** probe the running kernel's Landlock ABI version before constructing any ruleset:

```c
// Probing Landlock ABI version (returns ABI >= 1, or -1 with errno ENOSYS/EOPNOTSUPP)
int abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
```

* If `abi < 1` (or non-Linux OS), mark `landlock_available = false`.
* Never hardcode access-right bitmasks for an ABI higher than the probed `abi`; mask `handled_access_fs`, `handled_access_net`, and `scoped` strictly to the supported ABI table below.

### 5.2 Linux Landlock ABI Capability Matrix

| Landlock ABI | Min Linux Kernel | Capabilities Enforced by `sandbox/` | Degradation Rule When Below ABI |
| :--- | :--- | :--- | :--- |
| **ABI v1** | Linux 5.13 | Basic filesystem access control (read, write, execute, make/remove files & dirs) | If `< 1`, Landlock is unavailable (see Section 5.3). |
| **ABI v2** | Linux 5.19 | Adds `LANDLOCK_ACCESS_FS_REFER` (cross-directory link/rename control) | Omit `REFER` flag on ABI v1. |
| **ABI v3** | Linux 6.2 | Adds `LANDLOCK_ACCESS_FS_TRUNCATE` (file truncation control) | Omit `TRUNCATE` flag on ABI `< 3`. |
| **ABI v4** | Linux 6.7 | Adds `LANDLOCK_ACCESS_NET_BIND_TCP` & `LANDLOCK_ACCESS_NET_CONNECT_TCP` (TCP port scoping) | **Do not set `handled_access_net` on ABI `< 4`.** Log warning: *"Kernel TCP port ceiling inactive (requires ABI v4+)."* |
| **ABI v5** | Linux 6.10 | Adds `LANDLOCK_ACCESS_FS_IOCTL_DEV` (device file `ioctl` restriction) | Omit `IOCTL_DEV` flag on ABI `< 5`. |
| **ABI v6** | Linux 6.12 | Adds `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` & `LANDLOCK_SCOPE_SIGNAL` (IPC/signal scoping) | **Never assume UNIX socket or signal scoping on ABI `< 6`.** Leave `scoped = 0`. |
| **ABI v7** | Linux 6.15 | Adds kernel audit logging support for Landlock denials | Rely on `watchdog/` + `EACCES` error handling on ABI `< 7`. |
| **ABI v10+** | Future / Latest | UDP port filtering (not available on ABI v1–v9) | **Explicit Rule:** Never claim or assume kernel-level UDP filtering on kernels below ABI v10; rely on `watchdog/` for UDP attribution. |

### 5.3 Cross-OS Fallback Behavior

| Host Environment | Default Mode (`capguard run`) | Strict Mode (`capguard run --strict-os`) |
| :--- | :--- | :--- |
| **Native Linux (Kernel 5.13+, Landlock enabled)** | Activates Landlock up to probed ABI; prints active ABI banner; records posture in `store/`. | Succeeds if probed ABI meets policy requirements; exits **`3`** if Landlock is disabled in kernel. |
| **WSL2 (Windows 11, Kernel 5.15.57.1+)** | Landlock active by default (e.g., WSL 2.7.x+ ships Linux 6.18 / ABI v7). Enforces FS + TCP + IPC scoping; degrades UDP cleanly. | Succeeds if Landlock active; exits **`3`** if disabled. |
| **macOS (Native)** | Prints loud, unmistakable yellow/red banner to `stderr`: `WARNING: Linux kernel wall unavailable on macOS. Running app-level attribution/blocking ONLY.` Records `posture: "app_layer_only"` in `store/`. | **Aborts immediately with exit code `3`.** |
| **Windows (Native, outside WSL2)** | Prints loud, unmistakable banner to `stderr`: `WARNING: Linux kernel wall unavailable on native Windows (use WSL2/Docker for kernel wall). Running app-level attribution/blocking ONLY.` Records `posture: "app_layer_only"` in `store/`. | **Aborts immediately with exit code `3`.** |

---

## 6. Logging, Storage & Local UI Architecture (`store/` & `ui/`)

### 6.1 Safe Logging From Inside Landlock (`store/`)
If the target process is restricted by Landlock, `watchdog/` must still write alert events without granting untrusted packages write access to the log directory or letting them tamper with `capguard-lock.json`.

CapGuard enforces this via **Pre-Opened Append-Only Pipe / FD Isolation**:
1. **Before `landlock_restrict_self()`**, the trusted `capguard` parent process creates an OS pipe (or opens `.capguard/events.jsonl` with `O_WRONLY | O_APPEND | O_CLOEXEC`).
2. **Preferred Pattern (Parent Logger Pipe):** The parent `capguard` CLI process keeps the write handle to `.capguard/events.jsonl` (or SQLite) outside the sandbox and passes *only* the write-end pipe FD to `watchdog/`.
   * Landlock **never** grants the target process filesystem write access to `.capguard/` or `capguard-lock.json`.
   * Untrusted packages cannot truncate, delete, or overwrite historical logs or the lockfile on disk.
   * `watchdog/` writes single-line JSON records (`\n`-delimited) to the pre-opened pipe FD and flushes before raising `PermissionError`.

### 6.2 Local Dashboard Architecture & Safe Approvals (`ui/`)
`capguard ui` launches a lightweight **FastAPI** backend serving the compiled **React** frontend locally:
* **Strict Loopback Binding:** FastAPI **must** bind exclusively to `127.0.0.1` (default port `7700`, **TBD** — configurable via `--port`). Binding to `0.0.0.0` is strictly forbidden.
* **CSRF & Session Token Protection:**
  * On startup, `capguard ui` generates a cryptographically random 32-byte hex session token (`secrets.token_hex(32)`), prints the authenticated launch URL (`http://127.0.0.1:7700/?token=<TOKEN>`) to the terminal, and sets strict CORS (`allow_origins=["http://127.0.0.1:7700"]`).
  * All state-mutating endpoints (`POST /api/approve`, `POST /api/reject`) **must** validate the `X-CapGuard-Token` header; requests missing or mismatching the token return HTTP `401 Unauthorized`.
* **Atomic Scoped Policy Updates:**
  * When a developer clicks **Approve** in the UI, `ui/` calls `policy.approve_rule(lock_path, pkg_id, scoped_rule)`.
  * `policy/` validates that the rule is scoped to an exact `name@version` and explicit path/host (rejecting wildcard `*` grants), writes the updated JSON to a temporary file (`capguard-lock.json.tmp`) in the same directory, calls `fsync()`, and atomically replaces the lockfile via `os.replace()`.
  * Every UI approval appends an `audit_approval` record to `store/` with timestamp and scope.