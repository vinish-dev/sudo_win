# CapGuard — Granular Implementation Plan & Stop Gates (`IMPLEMENTATION_PLAN.md`)

> **Document Purpose:** Execution roadmap for human engineers and AI coding agents (`agy` / Antigravity). Breaks CapGuard into 7 small, verifiable vertical slices with strict stop gates, test criteria, and Git commit boundaries.
> **Alignment:** Strictly aligned with `PRD.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `SCHEMA_SPEC.md`, `POLICY_RULES.md`, and `TEST_ATTACK_PLAN.md`.

---

## 0. Execution & `agy` / Antigravity Workflow Rules

1. **One Slice = One Branch / One Conversation:** Start each phase (or sub-slice) in a fresh `agy` conversation using `/plan` so the agent produces an implementation plan artifact before editing code.
2. **Never Skip a Stop Gate:** Do **not** begin Phase $N+1$ until every Done Criterion and test ID in Phase $N$ passes locally.
3. **Security Review Gate:** After any change touching `policy/`, `watchdog/`, `installer/`, `sandbox/`, or `ui/` auth middleware, run `/diff` and invoke the `review-security-boundary` skill before committing.
4. **Granular Conventional Commits:** Commit per verified module (`feat(scanner): ...`, `test(kernel): ...`), never as one giant end-of-week dump.
5. **Human Red-Team Rule:** For every attack test in Phases 2–4, a human engineer must personally observe the **unprotected control run succeed** before trusting the **protected CapGuard block**.

---

## Phase 0: Repo Skeleton, Schema Validator & `capguard doctor`

**Goal:** Establish the exact module boundaries, fail-closed `SCHEMA_SPEC.md` validation, and verify host OS / WSL2 Landlock capabilities before writing any security logic.

### Deliverables
* Repository skeleton matching `ARCHITECTURE.md`:
  `capguard/{cli,scanner,installer,policy,watchdog,sandbox,store,ui}/`, `tests/{unit,integration,adversarial,kernel,fixtures}/`, `demo/`, `docs/`, `.agents/{rules,skills}/`.
* `pyproject.toml` configuring the `capguard` CLI entrypoint (`typer` or `click`, `pytest`, `jsonschema`).
* `policy/schema.py`: Draft 2020-12 JSON Schema validator for `capguard-lock.json` enforcing major-version fail-closed rules (`SCHEMA_SPEC.md` Section 1–2).
* `sandbox/probe.py` & `capguard doctor` CLI command reporting:
  * Host OS & release
  * CPU architecture (`uname -m`: `x86_64` vs. `aarch64`)
  * Python / Node.js runtime versions
  * `/sys/kernel/security/lsm` active LSM list (on Linux/WSL2)
  * Probed Landlock ABI version via `SYS_landlock_create_ruleset(..., LANDLOCK_CREATE_RULESET_VERSION)`

### Stop Gate (Done Criteria)
* [ ] `capguard doctor` runs cleanly on both native OS and Linux/WSL2 without crashing and prints accurate Landlock ABI (or `unavailable`).
* [ ] Validating a valid `capguard-lock.json` fixture passes; validating a malformed lockfile or `"schema_version": "2.0"` fails closed with exit code `1`.
* [ ] `pytest tests/unit/test_schema.py -v` passes 100%.

### Granular Git Commits
1. `chore(repo): initialize capguard package layout and pyproject.toml`
2. `feat(policy): add strict JSON Schema 2020-12 validator for capguard-lock.json`
3. `feat(sandbox): implement OS and Landlock ABI probe with capguard doctor CLI`

---

## Phase 1: Static AST Scanner, Lockfile Writer & `capguard diff`

**Goal:** Build the offline static analysis pipeline, deterministic `capguard-lock.json` serializer, scoped approval command, and CI-ready `capguard diff` gate.

### Deliverables
* `scanner/python_ast.py`: Pure-Python `ast` walker extracting capability signals (`fs_read`, `fs_write`, `env_read`, `network`, `subprocess`, `dynamic_code_flags`, `install_scripts_detected`) without executing target code.
* `policy/serializer.py`: Deterministic writer enforcing ASCII lexicographical sorting, POSIX `./` path normalization, deduplication, 2-space UTF-8 JSON, and zero volatile `generated_at_utc` churn (`SCHEMA_SPEC.md` Section 3).
* `policy/diff.py`: Implements the Permission-Jump Severity Matrix (`POLICY_RULES.md` Section 2) and outputs the Diff Report JSON (`SCHEMA_SPEC.md` Section 5).
* `policy/approve.py`: Scoped `capguard approve <pkg> <rule>` command rejecting wildcards (`*`, `/`) and performing atomic `fsync` + `os.replace()` writes.
* CLI commands: `capguard scan`, `capguard diff`, `capguard approve`.

### Stop Gate (Done Criteria)
* [ ] **`T-BEN-06` passes:** Running `capguard scan` twice on an unchanged repo yields byte-for-byte identical `capguard-lock.json`.
* [ ] `capguard diff` returns exit code `0` on unchanged/narrowed capabilities and exit code `2` on `CRITICAL`/`HIGH` jumps (e.g., `network: false -> true`, new `postinstall`, new `ctypes`).
* [ ] `capguard approve` rejects `--read "*"` or `--read "/"` with exit code `1`.
* [ ] `pytest tests/unit/ -v` passes 100%.

### Granular Git Commits
1. `feat(scanner): implement Python AST static capability extractor`
2. `feat(policy): add deterministic lockfile serializer and path normalizer`
3. `feat(policy): implement permission-jump differ and scoped approval writer`
4. `feat(cli): wire capguard scan, diff, and approve commands with unit tests`

---

## Phase 2: Demo Target API, Fixtures & `capguard run` Watchdog

**Goal:** Prove live per-package attribution and soft-blocking on a realistic FastAPI app with zero breakage on benign flows and 100% attribution on rogue flows.

### Deliverables
* **Fixtures (`tests/fixtures/`):**
  * `benign_fastapi_app/` (`python-dotenv` + `httpx` + `date-helper` + dummy `.env`).
  * `packages/date_helper_clean_1_0_0/` (pure utility) and `packages/date_helper_rogue_1_0_1/` (4 attack toggles: `.env` read, `os.environ` HTTP exfil to `127.0.0.1:9999`, `subprocess.run(["whoami"])`, `ctypes` bypass).
  * `mock_attacker_server.py` (local listener on `127.0.0.1:9999` counting received hits).
* `store/emitter.py`: Pre-opened append-only JSONL event writer (via parent pipe FD) matching `SCHEMA_SPEC.md` Section 4.
* `watchdog/attribution.py`: Stack-frame resolver skipping stdlib frames, mapping `site-packages`/`dist-info` to canonical `name@version`, handling editable installs/symlinks, and returning `"__unknown__"` for `<string>`/`eval` (`ARCHITECTURE.md` Section 4).
* `watchdog/hooks.py`: `sys.addaudithook()` bootstrapper injected before user code loads, enforcing `POLICY_RULES.md` Section 4 (noise allowlist) and Section 5 (`--learn`, `--warn`, `--enforce` with **log-before-abort**).
* CLI command: `capguard run [--learn|--warn|--enforce] -- <cmd>`.

### Stop Gate (Done Criteria)
* [ ] **Control Proof:** Running `date_helper_rogue_1_0_1` *without* `capguard` succeeds (reads `.env`, hits `127.0.0.1:9999`, runs `whoami`).
* [ ] **Benign Suite passes:** `T-BEN-01` through `T-BEN-05` pass with `0` block events and `< 5` startup noise events.
* [ ] **Adversarial Suite passes:** `T-ATK-01A`, `T-ATK-01B`, `T-ATK-02` (`0` hits on attacker server, zero raw secret values logged), `T-ATK-03`, `T-ATK-06` (symlink escape) all block and attribute `date-helper@1.0.1`.
* [ ] **Fail-Closed Suite passes:** `T-NEG-01` (corrupt lockfile → exit `1`), `T-NEG-05` (`eval()` → blocked as `__unknown__`), `T-NEG-06` (event flushed before `PermissionError`).

### Granular Git Commits
1. `test(fixtures): add benign FastAPI app, rogue helper package, and mock attacker server`
2. `feat(store): implement pre-opened append-only JSONL event emitter and reader`
3. `feat(watchdog): implement stack-frame package resolver and stdlib noise allowlist`
4. `feat(watchdog): implement sys.addaudithook enforcement modes with log-before-abort`
5. `test(adversarial): add Phase 2 benign, attack, and fail-closed verification suite`

---

## Phase 3: `capguard install` Safe Staging & Update-Jump Pause Gate

**Goal:** Stop supply-chain attacks that fire *during* `pip install` / `npm install` before the application ever starts.

### Deliverables
* `installer/staging.py`: Downloads/unpacks target package into an isolated temp directory with install/lifecycle scripts strictly disabled (e.g., `pip download --no-deps` + wheel/sdist inspection without executing `setup.py`; `--ignore-scripts` for npm).
* Integration with `scanner/` + `policy.diff_policies()` to detect newly introduced `setup.py` / `postinstall` hooks or `CRITICAL`/`HIGH` capability jumps.
* Interactive pause gate (or non-interactive CI exit code `2`) before promoting the staged package into the environment.
* CLI command: `capguard install <pkg>`.

### Stop Gate (Done Criteria)
* [ ] **`T-ATK-04` passes:** Installing `date_helper_rogue_1_0_1` via `capguard install` never creates `/tmp/pwned_install`, flags `install_script` + `network_connect` (`CRITICAL`), and exits with code `2`.
* [ ] Installing `date_helper_clean_1_0_0` via `capguard install` succeeds cleanly with exit code `0`.

### Granular Git Commits
1. `feat(installer): implement script-disabled package staging and diff gate`
2. `feat(cli): wire capguard install command and add T-ATK-04 integration test`

---

## Phase 4: Linux Landlock Helper (`sandbox/`) & Bypass Proof

**Goal:** Enforce the real OS-level process-wide ceiling on Linux and WSL2 so native C / `ctypes` bypasses cannot escape CapGuard.

### Deliverables
* `sandbox/ceiling.py`: Computes the process-wide capability union from `capguard-lock.json` + runtime stdlib/workspace paths (explicitly excluding `capguard-lock.json` and `.capguard/` from write rules, and excluding `~/.ssh`, `~/.aws`, and unauthorized ports).
* `sandbox/landlock.py` (or tiny Rust helper binary — **TBD**):
  * Probes kernel ABI and masks flags strictly to supported ABI (ABI v1–v7; never assumes UDP below ABI v10 or UNIX scoping below ABI v6).
  * Calls `PR_SET_NO_NEW_PRIVS` and `landlock_restrict_self()` **before** importing/executing target code.
  * **Fail-closed:** Never wraps Landlock syscalls in a silent `best_effort` catch; aborts with exit code `3` on unexpected kernel error or `--strict-os` mismatch.
* Cross-OS posture banner (`ARCHITECTURE.md` Section 5.3) recorded in `store/`.

### Stop Gate (Done Criteria — Verified on WSL2 / Linux)
* [ ] **`T-ATK-05` passes:** `ctypes.CDLL("libc.so.6").open(...)` and raw libc `connect()` to `127.0.0.1:9999` return `EACCES` under `capguard run --enforce` even after bypassing `sys.addaudithook`.
* [ ] **`T-NEG-02` & `T-NEG-03` pass:** Invalid Landlock path or `--strict-os` on unsupported kernel/OS aborts loudly with exit code `3`.
* [ ] **`T-NEG-04` passes:** Default mode on Windows/macOS prints loud `app_layer_only` banner and logs posture to `store/`.
* [ ] **`T-NEG-07` passes:** Rogue child process cannot overwrite `capguard-lock.json` or `.capguard/events.jsonl` (`EACCES`).
* [ ] `pytest tests/kernel/ -v` passes 100% on Linux/WSL2.

### Granular Git Commits
1. `feat(sandbox): implement process-wide capability union builder`
2. `feat(sandbox): implement fail-closed Landlock ABI enforcer and pre-exec hook`
3. `test(kernel): add Linux/WSL2 Landlock ctypes bypass and fail-closed tests`

---

## Phase 5: Localhost FastAPI Backend, Minimalist React Dashboard & `/browser` Smoke Tests

**Goal:** Ship a hardened, utilitarian `localhost` control plane (`capguard ui`) for viewing packages, diffs, and live alerts, and performing token-authenticated scoped approvals.

### Deliverables
* `ui/server.py` (FastAPI):
  * Binds strictly to `127.0.0.1:7700` (configurable `--port`; `0.0.0.0` forbidden).
  * Generates 32-byte random session token (`secrets.token_hex(32)`), prints authenticated launch URL, and enforces `X-CapGuard-Token`, strict `Host`, and strict `Origin` middleware (`THREAT_MODEL.md` Section 5).
  * Implements `GET /api/packages`, `GET /api/diffs`, `GET /api/alerts` (polling + SSE), and `POST /api/approve` (`SCHEMA_SPEC.md` Section 6).
* `ui/frontend/` (React + Tailwind, built to static assets served by FastAPI):
  * Top OS posture pill (`Linux Landlock: Active (ABI vX)` vs. `App-Layer Only`).
  * 3 minimalist views: **Packages**, **Permission Diffs**, and **Live Alerts** (SSE stream).
  * Confirmation dialog showing exact scoped tuple before approving `CRITICAL`/`HIGH` rules.
* CLI command: `capguard ui`.

### Stop Gate (Done Criteria)
* [ ] **Dashboard Security Suite passes:** `T-UI-01` through `T-UI-06` pass (`401` on missing/bad token, `403` on bad `Origin`/`Host`/wildcard, loopback-only bind).
* [ ] **Live `/browser` Smoke Test passes:** Open `http://127.0.0.1:7700/?token=<TOKEN>` in Chrome via Antigravity `/browser`, verify all 3 views render with zero console errors, trigger a live block in terminal, and watch the alert appear in real time via SSE.

### Granular Git Commits
1. `feat(ui): implement loopback-only FastAPI backend with token and CSRF/Host hardening`
2. `feat(ui): build minimalist React dashboard for packages, diffs, and live SSE alerts`
3. `test(ui): add dashboard security tests (T-UI-01 to T-UI-06) and browser smoke verification`

---

## Phase 6: Stage Demo Script, Honest-Limitations README & E2E Sign-Off

**Goal:** Package a repeatable, zero-flakiness live stage demo and publication-ready documentation.

### Deliverables
* `demo/run_demo.sh`: Automated, color-coded 4-act demo runner:
  * **Act 1:** Benign FastAPI app boots cleanly under `capguard run --enforce` (`python-dotenv` reads `./.env`, API returns `200`).
  * **Act 2:** Upgrade `date-helper` `1.0.0 -> 1.0.1`; `capguard diff` catches `postinstall` + `network` jump and exits `2`.
  * **Act 3:** Trigger live `.env` read, `os.environ` exfil to `127.0.0.1:9999`, `whoami` shell exec, and `ctypes` bypass; show every block in terminal + live `127.0.0.1:7700` dashboard.
  * **Act 4:** Approve a legitimate scoped rule via `capguard ui` and verify atomic `capguard-lock.json` diff.
* `README.md`: Quickstart, architecture summary, OS compatibility table, and an explicit **Honest Platform Limitations** section (PEP 578/551, process-wide Landlock granularity, AST blind spots).

### Stop Gate (Final Sign-Off)
* [ ] `pytest tests/ -v` passes 100% on Linux/WSL2 (and cross-platform subset passes on Windows/macOS).
* [ ] `demo/run_demo.sh` runs end-to-end in under 90 seconds with zero manual hacks.
* [ ] Final `review-security-boundary` skill audit passes with zero open findings.

### Granular Git Commits
1. `feat(demo): add scripted 4-act live stage demo runner`
2. `docs(readme): add quickstart, OS compatibility matrix, and honest limitations`