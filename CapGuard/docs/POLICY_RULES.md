# CapGuard — Policy Rules & False-Positive Governance (`POLICY_RULES.md`)

> **Document Purpose:** Deterministic decision rules for `policy/`, `scanner/`, `installer/`, `watchdog/`, and `ui/`. Eliminates ambiguity around risk classification, CI-breaking diffs, approval scoping, noise filtering, and runtime mode behavior.
> **Alignment:** Strictly aligned with `PRD.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, and `SCHEMA_SPEC.md`.

---

## 1. Sensitivity Classification Table (Hardcoded Tiers)

Every capability signal or runtime target is classified into one of four immutable risk tiers. **Higher tiers always win** when a target matches multiple patterns (e.g., `./.env` is inside the project workspace, so it matches `MEDIUM`, but it also matches `.env*`, so it is classified as **`CRITICAL`**).

| Tier | Capabilities & Targets | Concrete Examples | Auto-Baseline Behavior (`capguard scan`) |
| :--- | :--- | :--- | :--- |
| **`LOW`** | • Reading files inside the package's own install directory (`site-packages/<pkg>/`, `node_modules/<pkg>/`)<br>• Reading/writing temporary files inside OS temp dirs | `site-packages/date_helper/data.json`, `/tmp/capguard-*`, `os.tmpdir()` | **Auto-allowed** (`status: "auto-baseline"`). Does not trigger CI failure. |
| **`MEDIUM`** | • Reading non-sensitive files inside the project workspace (`./`)<br>• Reading declared non-secret config files<br>• Reading non-sensitive runtime env vars | `./data/*.csv`, `./templates/*.html`, `./config.json`, `env_read` for `NODE_ENV`, `TZ`, `LANG`, `PORT`, `DEBUG` | **Recorded in baseline** (`status: "auto-baseline"`). Requires review if newly added in a later version. |
| **`HIGH`** | • Outbound network connections (`network_connect`)<br>• Reading arbitrary/unclassified environment variables (`env_read`)<br>• Writing files outside temp directories (`fs_write` in workspace or home)<br>• Dynamic code execution signals (`eval`, `exec`, `importlib`, `new_function`) | `api.stripe.com:443`, `127.0.0.1:9999`, `env_read("CUSTOM_URL")`, `fs_write("./dist/out.json")`, `eval()` | **Flagged for explicit human review.** Blocked by default in `--enforce` unless explicitly approved in `capguard-lock.json`. |
| **`CRITICAL`** | • Secret & credential files (`.env*`, SSH, cloud creds, package manager tokens, OS keyrings)<br>• Sensitive env var keys (matching secret-name patterns)<br>• Subprocess & shell execution (`subprocess_exec`)<br>• Native/FFI hook-bypass primitives (`ctypes`, `native_addon`)<br>• Package install-time scripts (`install_script`) | `./.env`, `./.env.local`, `~/.ssh/*`, `~/.aws/*`, `~/.kube/config`, `~/.pypirc`, `~/.npmrc`, `*_KEY`, `*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `DATABASE_URL`, `subprocess.Popen`, `/bin/sh`, `ctypes.CDLL`, `postinstall`, `setup.py` | **Hard-flagged & blocked by default.** Never auto-approved. Requires explicit scoped approval (`name@version` + exact target) and triggers exit code `2` in `diff`/`install`. |

### 1.1 Sensitive Environment Variable Pattern (`deny_sensitive: true`)
When `env_read.deny_sensitive` is `true` (the default in `SCHEMA_SPEC.md`), any environment variable key matching the following case-insensitive regex is automatically elevated to **`CRITICAL`**:

```regex
(?i)(SECRET|TOKEN|PASSWORD|PASSWD|PWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH|CREDENTIAL|JWT|DATABASE_URL|DB_PASS|AWS_|STRIPE_|OPENAI_|GITHUB_TOKEN|NPM_TOKEN)
```

---

## 2. Permission-Jump Severity Matrix (`capguard diff` & `capguard install`)

When `policy.diff_policies(old, new)` compares an existing `capguard-lock.json` against a new scan or staged update, each transition is assigned a severity and a `requires_approval` boolean.

**Breaking Rule:** Any diff containing at least one change with `requires_approval: true` sets `has_blocking_jumps: true` and causes `capguard diff` / `capguard install` to exit with **exit code `2`**.

| Transition Type | Example | Calculated Severity | `requires_approval` (Breaks CI / Pauses Install?) |
| :--- | :--- | :--- | :--- |
| **Network enabled** (`false -> true`) | `date-helper`: `network.enabled: false -> true` | **`CRITICAL`** | **Yes (Exit `2`)** |
| **New install script added** | `install_scripts_detected: [] -> ["postinstall"]` or `["setup.py"]` | **`CRITICAL`** | **Yes (Exit `2`)** |
| **Subprocess enabled** (`false -> true`) | `subprocess.enabled: false -> true` | **`CRITICAL`** | **Yes (Exit `2`)** |
| **New `CRITICAL` file/env read** | `fs_read` adds `./.env`, `~/.ssh/*`, or `*_SECRET` | **`CRITICAL`** | **Yes (Exit `2`)** |
| **New native/FFI flag** | `dynamic_code_flags` adds `ctypes` or `native_addon` | **`CRITICAL`** | **Yes (Exit `2`)** |
| **New outbound host added** (when `network` already `true`) | `allow_hosts` adds `evil.example:443` | **`HIGH`** | **Yes (Exit `2`)** |
| **New dynamic code flag** | `dynamic_code_flags` adds `eval`, `exec`, `importlib`, or `new_function` | **`HIGH`** | **Yes (Exit `2`)** |
| **New workspace write** | `fs_write` adds `./output/` | **`HIGH`** | **Yes (Exit `2`)** |
| **New non-sensitive `env_read` key** | `env_read.allow` adds `LOG_LEVEL` | **`MEDIUM`** | **Yes (Exit `2`)** (if transitive) / **Warn** (if direct) |
| **New workspace read** | `fs_read` adds `./data/` | **`MEDIUM`** | **Yes (Exit `2`)** |
| **New `LOW` capability** (own dir / `/tmp`) | `fs_write` adds `/tmp/pkg-cache` | **`LOW`** | **No** (logged in diff summary, exit `0`) |
| **Capability removed / narrowed** | `network.enabled: true -> false` | **`NONE`** | **No** (improvement; auto-accepted, exit `0`) |
| **Patch/minor bump with identical capabilities** | `date-helper@2.1.0 -> 2.1.1` (zero new caps) | **`NONE`** | **No** (exit `0`) |

> **Transitive Escalation Rule:** If a **transitive** dependency (`direct: false`) requests any `HIGH` or `CRITICAL` capability, the diff output must explicitly tag it `[TRANSITIVE ESCALATION]` so reviewers scrutinize it more closely than a direct dependency.

---

## 3. Approval Scoping & Version-Bump Invalidation Rules

To prevent developers from accidentally disabling CapGuard under deadline pressure, `policy.approve_rule()` enforces four strict invariants across both the CLI (`capguard approve`) and the local dashboard (`POST /api/approve`):

1. **No Wildcard or Global Grants:**
   * Reject any approval containing `"*"`, `"/"`, `"**"`, `"0.0.0.0"`, or `"all"` for `fs_read`, `fs_write`, `env_read.allow`, `network.allow_hosts`, or `subprocess.allow_executables`.
   * Return CLI exit code `1` or HTTP `403 Forbidden` (`WILDCARD_GRANT_FORBIDDEN`).
   * There is **no** "Disable CapGuard for this package" button.
2. **Exact Four-Part Scope Tuple:**
   * Every approval is bound strictly to: `(package_id [name@version], action, normalized_target, reason)`.
   * Example: Approving `python-dotenv@1.0.1` for `fs_read` on `./.env` grants **only** read access to `./.env`. It leaves `fs_write: []`, `network.enabled: false`, and `subprocess.enabled: false` completely locked.
3. **Automatic Re-Review on Version Bump:**
   * Because approvals are keyed by `name@version`, upgrading `python-dotenv@1.0.1` → `1.0.2` does **not** silently carry over `CRITICAL` or `HIGH` approvals without a diff check.
   * If `1.0.2` requests the *exact same* scoped `./.env` read and zero new capabilities, `capguard diff` prompts for a fast re-confirmation (or `--carry-unchanged-approvals` if explicitly passed by the developer).
   * If `1.0.2` adds *any* new capability (e.g., `network: true`), the prior approval is invalidated for the new version and triggers a full `CRITICAL` block (exit code `2`).
4. **Canonical Path Check Before Approval:**
   * Before writing an `fs_read` or `fs_write` approval, `policy/` normalizes the path (POSIX `/`, anchored to `./`, collapsed `..`) and checks whether it is a symlink pointing outside the workspace. If it is, CapGuard prints the resolved `realpath()` target and requires confirmation of the real target.

---

## 4. Startup & Stdlib Noise Suppression Allowlist

Without noise suppression, `--learn` and `--warn` modes would flood developers with hundreds of harmless interpreter startup reads (loading `.pyc` bytecode, SSL certificates, and timezone tables). `watchdog/` silently allows the following **read-only** system paths *before* evaluating package rules:

### 4.1 Python Benign Read Allowlist
* **Standard Library & Interpreter Internals:** Read-only access inside `sys.prefix`, `sys.base_prefix`, `sysconfig.get_path("stdlib")`, and `sysconfig.get_path("platstdlib")` (`.py`, `.pyc`, `.so`, `.pyd`, `__pycache__/*`).
* **Package Metadata & Own Files:** Read-only access by package `P` to its own `site-packages/<P>/**` and `*.dist-info/**` metadata (`METADATA`, `RECORD`, `entry_points.txt`).
* **SSL / TLS CA Bundles:** Read-only access to `/etc/ssl/certs/**`, `/etc/pki/tls/certs/**`, `certifi/cacert.pem`, and macOS/Windows system cert stores.
* **Locale, Timezone & System Info:** Read-only access to `/usr/share/zoneinfo/**`, `/usr/share/locale/**`, `/etc/localtime`, `/etc/hosts`, `/etc/resolv.conf`, `/etc/nsswitch.conf`, `/proc/self/stat`, and `/dev/urandom`.

### 4.2 Node.js Benign Read Allowlist
* **Runtime & Built-ins:** Internal `node:*` modules and V8 snapshot/ICU data files.
* **Package Own Files:** Read-only access by package `P` to its own `node_modules/<P>/**` and `package.json`.
* **System Certs & DNS:** Same read-only CA bundle and `/etc/hosts` / `/etc/resolv.conf` paths as above.

### 4.3 Strict Noise-Suppression Guardrails
* **Read-Only Forever:** The noise allowlist **never** grants `fs_write`, `network_connect`, or `subprocess_exec`.
* **Never Covers Workspace Secrets:** Even if a project places `.env`, `.npmrc`, or `.pypirc` inside the workspace or home directory, those paths are **never** matched by the noise allowlist.
* **No Silent Suppression of Sensitive Files:** `/etc/shadow`, `/etc/passwd`, `~/.ssh/*`, and `~/.aws/*` are explicitly excluded from any system read allowlist.

---

## 5. Runtime Mode Transition Rules (`--learn`, `--warn`, `--enforce`)

### 5.1 Mode Behavior Matrix

| Event / Caller Condition | `--learn` Mode (Discovery) | `--warn` Mode (Dev / Staging) | `--enforce` Mode (CI / Production) |
| :--- | :--- | :--- | :--- |
| **Matches Startup/Stdlib Noise Allowlist** | Allow silently (not logged) | Allow silently (not logged) | Allow silently (not logged) |
| **Attributed to `__app__` (Trusted Workspace)** | Allow silently | Allow silently | **Allow** (still bounded by Landlock process ceiling) |
| **Attributed to 3P Package — Matches `capguard-lock.json`** | Allow silently | Allow silently | **Allow** |
| **Attributed to 3P Package — Missing from Lockfile (`LOW`/`MEDIUM`)** | Allow + emit `learn` candidate to `store/` | Allow + emit `warn` to `store/` & `stderr` | **1. Emit `block` to `store/`**<br>**2. Print block + `capguard approve` hint to `stderr`**<br>**3. Raise `PermissionError` / `EACCES`** |
| **Attributed to 3P Package — Missing from Lockfile (`HIGH`/`CRITICAL`)** | Allow + emit `learn` candidate tagged `[NEEDS REVIEW]` to `store/` | Allow + emit loud red `warn` to `store/` & `stderr` | **1. Emit `block` to `store/`**<br>**2. Print block + `capguard approve` hint to `stderr`**<br>**3. Raise `PermissionError` / `EACCES`** |
| **Attributed to `__unknown__` (`eval`, `<string>`, stripped native)** | Allow + emit `unattributed_dynamic_call` with full stack to `store/` | Allow + emit loud `warn` with full stack | **Fail-closed: Emit `block` with full stack, then raise `PermissionError` / `EACCES`** |

### 5.2 `--learn` Merge Rules (Preventing Accidental Auto-Approval)
When a developer finishes a `--learn` run and merges learned candidates into `capguard-lock.json`:
* **`LOW` candidates** may be merged with `approval.status = "auto-baseline"`.
* **`MEDIUM`, `HIGH`, and `CRITICAL` candidates** are **never** auto-approved silently. They are written to a pending diff/review queue (or printed as exact `capguard approve` commands) so a human explicitly reviews and approves them before switching to `--enforce`.

---

## 6. Deterministic Rule Evaluation Order (`policy.evaluate()`)

Every intercepted runtime call in `watchdog/` must execute these exact steps in order:

1. **Normalize Target:** Resolve symlinks via `os.path.realpath()` for filesystem targets; normalize host/port for network targets; extract key name only (never value) for `env_read`.
2. **Check Noise Allowlist:** If `action == "fs_read"` and target matches Section 4 (and is not a `CRITICAL` secret path) → return `ALLOW (noise_allowlist)`.
3. **Check Caller Trust:**
   * If `caller.kind == "app"` → return `ALLOW (trusted_app)`.
   * If `caller.kind == "unknown"` → evaluate per Mode Matrix (`BLOCK` in `--enforce`).
4. **Lookup Package Entry:** Fetch `PackageEntry` for `caller.package_id` (`name@version`) from `capguard-lock.json`.
   * If package is missing from lockfile → treat as zero capabilities (default-deny).
   * If `approval.status == "blocked"` → return `BLOCK (explicitly_blocked)`.
5. **Match Scoped Capability:**
   * `fs_read` / `fs_write`: Check normalized target against exact path or scoped glob in `capabilities.fs_read` / `fs_write`.
   * `env_read`: If key matches `capabilities.env_read.allow` → `ALLOW`. Else if `deny_sensitive == true` and key matches Section 1.1 regex → `CRITICAL` denial.
   * `network_connect`: Require `capabilities.network.enabled == true` AND (if `allow_hosts` is non-empty, target must match an entry in `allow_hosts`).
   * `subprocess_exec`: Require `capabilities.subprocess.enabled == true` AND (if `allow_executables` is non-empty, binary must match an entry in `allow_executables`).
6. **Apply Mode & Emit Event:**
   * If matched → return `ALLOW (rule_matched)`.
   * If unmatched → apply Section 5.1 Mode Matrix (**log to `store/` first**, then raise `PermissionError` / `EACCES` in `--enforce`).