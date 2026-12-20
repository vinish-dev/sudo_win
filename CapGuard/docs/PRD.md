# CapGuard — Product Requirements Document (PRD)

---

## 1. Project Overview & One-Line Pitch

| Field | Details |
| :--- | :--- |
| **Project Name** | **CapGuard** |
| **Status** | Planning / Pre-Development |
| **Target Release Scope** | v1 MVP (Python-first recommended; primary ecosystem confirmation tracked in Open Questions) |
| **Product Type** | 100% local developer toolset (installable CLI + runtime watchdog + optional `localhost` dashboard) |

**One-Line Pitch:**
> Think of Android or iOS app permissions (*"Allow Calculator to access your Contacts?"*), except for the free `npm` and `pip` helper packages inside your backend code.

**Plain-Language Summary:**
CapGuard is a local-first **dependency capability firewall**—a security tool that runs directly on a developer's laptop, CI (Continuous Integration) server, or Linux production machine with nothing uploaded to the cloud. It scans the third-party code packages a project installs, writes down what each package is allowed to touch in a simple rulebook file (`capguard-lock.json`), warns the team if an update suddenly asks for new access, and blocks rule-breaking actions while the app runs.

---

## 2. The Problem (With a Concrete Story)

Modern backend apps built with Python or Node.js rely on hundreds of free, open-source helper packages installed via `pip` or `npm`. Today, those ecosystems treat every package with **ambient authority**—meaning every single installed package inherits the exact same operating-system permissions as your main application code.

When you install a tiny library just to format dates or clean up CSV text, it can quietly:
* Read secret files on disk (like `.env`, which stores database passwords and API keys, or `~/.ssh` keys).
* Read secrets already loaded into the app's memory (`os.environ` or `process.env`).
* Run terminal commands (`subprocess` / `child_process`).
* Send stolen data anywhere on the internet.

### A Step-by-Step Real-World Story
1. **The Innocent Install:** A developer installs a popular library—or a tiny **transitive dependency** (a hidden helper package pulled in automatically by another package).
2. **The Hijack:** An attacker takes over a maintainer's account and publishes a poisoned update. *(For example, in late March 2026, attackers hijacked the maintainer account of `axios` and pushed versions that pulled in a fake package, `plain-crypto-js`, whose install script dropped malware before covering its tracks.)*
3. **The Silent Theft:** The moment a developer or build server runs `npm install` or `pip install`, the package's **lifecycle script** (setup code like `postinstall` or `setup.py` that runs automatically during installation) fires—or the package waits until the app starts. It reads `.env` secrets and sends them to an attacker's server over the internet.
4. **Why Standard Scanners Miss It:** Normal security scanners check **CVEs** (Common Vulnerabilities and Exposures—a public list of *already reported* security bugs). When a package is hijacked today, it is a brand-new ("zero-day") attack. Nobody has reported it yet, so standard scanners show a green checkmark while the theft happens.

---

## 3. Our Solution & Core Product Principles

CapGuard puts third-party packages on a strict **"only touch what you actually need"** rulebook (known as **least privilege**).

### The Four Pillars of CapGuard
1. **Safe Install & Build-Time Scan:** Before install scripts run, CapGuard stages new packages with scripts disabled, inspects their code using **static analysis** (reading source code structure via an **AST**—Abstract Syntax Tree—without running it), and generates an estimated permission rulebook (`capguard-lock.json`).
2. **Update Jump Warnings:** When a package updates later, CapGuard compares the old rulebook against the new scan. If a date formatter suddenly asks for internet access or adds an install script, CapGuard pauses and warns the developer.
3. **Live Runtime Blocking:** While the app runs, a lightweight **watchdog** (a small helper hook injected at startup) tracks file reads, environment lookups, network calls, and shell commands. If a package breaks its rule, CapGuard logs the exact culprit package and blocks the call. On Linux and WSL2, an extra **kernel safety wall** backs this up at the operating-system level.
4. **100% Local Visibility:** A clean web dashboard running only on `localhost` (`127.0.0.1`, meaning only accessible from your own computer) shows every package's permissions, red/green update diffs, and live blocked-attempt logs.

### Core Product Principles
* **Clear Trust Boundary:** The developer's own application code is trusted by default. Third-party dependencies are untrusted and get scoped, least-privilege rules.
* **Fail-Closed, Never Fail-Open:** If the rulebook is corrupted or the Linux kernel sandbox fails to initialize in strict mode, CapGuard stops loudly with an error instead of silently running unprotected.
* **Log Before Aborting:** Whenever CapGuard blocks an action, it writes a clear, plain-English log entry *before* stopping the call so developers always know what happened and why.
* **Zero Cloud Lock-In:** Everything runs locally. No source code, secrets, or logs ever leave the developer's machine.

---

## 4. How It Works Across Workflows (Developer vs. End User)

CapGuard only protects commands run *through* `capguard` (for example, via `package.json` scripts, a `Dockerfile`, CI pipelines, or terminal commands).

### Stage 1: Installing & Updating Packages
* The developer runs `capguard install <pkg>` instead of raw `pip install` or `npm install`.
* CapGuard downloads the package with install scripts disabled first, scans it, and compares it against `capguard-lock.json`.
* If a new install script or sudden permission jump appears, CapGuard pauses and asks for human review before completing the install. In CI pull requests, `capguard diff` fails the build if unapproved jumps exist.

### Stage 2: Developing Locally
* **Learning / Warn Mode:** During early setup, the developer runs `capguard run --learn -- python app.py` (or `--warn`). Because static code scanning can miss dynamic code, learning mode lets the app run normally while recording what each package *actually* touches.
* **One-Command Scoped Approvals:** If a legitimate package like `python-dotenv` (or `dotenv`) gets flagged for reading `./.env`, the developer approves *only* that exact path for that exact version:
  `capguard approve python-dotenv --read ./.env`
  Even after approval, `python-dotenv` still has `network: false` and `exec: false`—so it can read `.env` without being able to send it anywhere.

### Stage 3: Running in Production
* The server or Docker container starts the app with `capguard run --enforce -- python app.py`.
* Both the app-level watchdog and the Linux kernel safety wall run together. Any unapproved file read, outbound connection, or shell command is blocked and logged immediately.

### Developer Experience vs. End User Experience

| Aspect | What the Developer Sees | What the App's End User Sees |
| :--- | :--- | :--- |
| **Normal Operation** | Clean startup banner showing active protection mode (`enforce` + Linux Landlock status). | Nothing changes—the app works normally with minimal startup overhead. |
| **When a Legitimate Package Needs Access** | Clear terminal error or dashboard alert naming the package, the blocked target, and the exact `capguard approve` command. | N/A (resolved during dev/testing in `--learn` or `--warn` mode). |
| **When a Rogue Package Attacks** | Instant red alert in terminal and `localhost` dashboard naming the offending package and blocked target. | Their data and account stay safe; the rogue background action fails cleanly without leaking secrets. |

---

## 5. OS & Platform Compatibility Matrix

Almost every feature of CapGuard works across Linux, Windows, and macOS. Only the deepest OS-level kernel wall is Linux-only (which also works on Windows via **WSL2**—Windows Subsystem for Linux 2).

| Feature | Linux & WSL2 | Windows (Native) | macOS |
| :--- | :--- | :--- | :--- |
| **Static code scanner & `capguard-lock.json`** | Works | Works | Works |
| **Safe install check & update jump warnings** | Works | Works | Works |
| **App-level soft blocking & package naming** | Works (attribution layer) | Works (attribution layer) | Works (attribution layer) |
| **Local `localhost` dashboard & attack logs** | Works | Works | Works |
| **Linux kernel safety wall (Landlock)** | **Works** (built into Linux 5.13+ and WSL2 5.15.57.1+; enforces file paths and TCP ports; no root needed) | Not available (use WSL2 or Docker) | Not available (macOS does not use Landlock) |
| **Optional deeper kernel hooks (eBPF LSM)** | **Optional / Post-MVP** (works on modern Linux when `bpf` LSM is enabled; WSL2 requires checking kernel/boot config) | Not available | Not available |

**Why this split works in the real world:** Developers on native Windows and macOS still get daily protection from the scanner, safe installer, update warnings, app-level watchdog, and dashboard. Meanwhile, real backend servers, Docker containers, and CI runners mostly run Linux—where the kernel wall provides hard backup enforcement.

---

## 6. Features & MVP Scope

### Must-Have (v1 MVP)

#### 1. Environment Check (`capguard doctor`)
* **User Story:** *As a developer, I want to check what security layers my machine supports so I know whether Linux kernel protection is active.*
* **Acceptance Criteria (Pass/Fail):**
  * **Pass:** Prints OS, CPU architecture, runtime version, and Linux Landlock ABI (Application Binary Interface—the version of Landlock features supported by the kernel) status cleanly.
  * **Fail:** Crashes on non-Linux systems or falsely claims Landlock is active when unavailable.

#### 2. Static Scanner & Lockfile (`capguard scan` & `capguard diff`)
* **User Story:** *As a developer, I want to scan my installed dependencies into a readable rulebook and get warned if an update asks for new permissions.*
* **Acceptance Criteria (Pass/Fail):**
  * **Pass:** Generates a deterministic, sorted `capguard-lock.json` distinguishing direct vs. transitive packages and flagging install scripts and dynamic code (`eval`, `exec`, `ctypes`). Running `capguard diff` exits with code `0` on no changes and code `2` on unapproved permission jumps.
  * **Fail:** Output order changes randomly between runs, or a package jumping from `network: false` to `network: true` returns exit code `0`.

#### 3. Safe Install Gate (`capguard install`)
* **User Story:** *As a developer, I want new packages scanned before their install scripts run so a hijacked package cannot attack me during installation.*
* **Acceptance Criteria (Pass/Fail):**
  * **Pass:** Stages the package with install scripts disabled, scans it, and pauses with a clear prompt if unexpected install scripts or high-risk permissions are detected.
  * **Fail:** Executes a package's `setup.py` or `postinstall` script before scanning completes.

#### 4. Runtime Watchdog (`capguard run` — `--learn`, `--warn`, `--enforce`)
* **User Story:** *As a developer, I want CapGuard to watch my running app, block rule-breaking packages, and tell me the exact package name.*
* **Acceptance Criteria (Pass/Fail):**
  * **Pass:** Intercepts file opens, env lookups, network calls, and subprocess commands; attributes the caller via stack inspection; logs before aborting in `--enforce` mode; and allows scoped approvals via `capguard approve`.
  * **Fail:** Blocks a call without logging the package name, or silently allows a rule violation in `--enforce` mode.

#### 5. Linux Kernel Ceiling (Landlock Wrapper)
* **User Story:** *As a backend developer on Linux/WSL2, I want an OS-level backup wall so a sneaky package cannot bypass app-level hooks.*
* **Acceptance Criteria (Pass/Fail):**
  * **Pass:** Applies a Landlock ruleset before untrusted target code executes, blocking unauthorized sensitive paths (e.g., `~/.ssh`) even if a script bypasses Python/Node hooks. Exits with code `3` if `--strict-os` is set and Landlock cannot initialize.
  * **Fail:** Swallows Landlock setup errors and runs unconfined while reporting protection as active.

#### 6. Localhost Dashboard (`capguard ui`)
* **User Story:** *As a developer, I want a simple local web page to inspect package permissions, review update diffs, and watch live blocked attempts.*
* **Acceptance Criteria (Pass/Fail):**
  * **Pass:** Binds strictly to `127.0.0.1`, displays Packages, Permission Diffs, and Live Alerts views, and requires a local session token for any Approve/Reject action.
  * **Fail:** Binds to `0.0.0.0` (exposing it to the network) or lets unauthenticated requests approve permissions.

#### 7. Demo Target App & Attack Kit
* **User Story:** *As a presenter, I want a realistic sample API app and a simulated rogue helper package so I can prove CapGuard works live.*
* **Acceptance Criteria (Pass/Fail):**
  * **Pass:** Harmless API routes and legitimate `.env` loading work smoothly; toggling rogue actions (`.env` theft, env exfiltration, outbound socket, `whoami` shell command) gets blocked and logged live.

---

### Later / Post-MVP
* Second ecosystem support (adding Node.js if starting with Python, or vice versa).
* Optional **eBPF LSM** (Extended Berkeley Packet Filter Linux Security Module—a deeper Linux kernel hook for syscall auditing) on native Linux.
* True per-package kernel isolation by running untrusted packages in separate worker processes.
* Pre-built GitHub Actions marketplace wrapper for automated PR comments.

### Explicit Non-Goals (What We Are Deliberately NOT Building)
* **No cloud platform or SaaS dashboard:** Zero data leaves the developer's machine.
* **No CVE database replacement:** CapGuard complements CVE scanners; it does not replace them.
* **No native Windows or macOS kernel drivers:** No Windows AppContainer or macOS Seatbelt enforcement in v1.
* **No claim of an unbreakable in-process sandbox:** App-level hooks are honestly framed as attribution and soft-blocking, backed by Linux Landlock.
* **No multi-user cloud authentication** on the local dashboard.

---

## 7. Core User Flows & CLI / UI Experience

### Everyday CLI Commands
| Command | Purpose | Exit Codes |
| :--- | :--- | :--- |
| `capguard doctor` | Check OS, runtime, and Landlock ABI support | `0` ok |
| `capguard scan` | Scan dependencies and write `capguard-lock.json` | `0` ok, `1` error |
| `capguard install <pkg>` | Stage without scripts, scan, and install safely | `0` ok, `2` unapproved jump |
| `capguard diff` | Compare current dependencies against lockfile (CI gate) | `0` clean, `2` unapproved jump |
| `capguard run --learn -- <cmd>` | Run app and record real permissions used | App's exit code |
| `capguard run --enforce -- <cmd>` | Run app with watchdog + Linux Landlock active | `1` violation, `3` OS sandbox error |
| `capguard approve <pkg> <rule>` | Add a scoped approval for a specific package version | `0` ok |
| `capguard ui` | Start the local dashboard on `http://127.0.0.1:7700` | `0` clean exit |

### Sample Terminal Output: Update Jump Warning (`capguard diff`)
```text
[CapGuard] Comparing installed packages against capguard-lock.json...

CRITICAL PERMISSION JUMP DETECTED:
  Package: fast-date-helper (1.2.0 -> 1.2.1) [transitive]
  Changes:
    + install_scripts: false -> true (postinstall detected)
    + network:         false -> true (outbound HTTP call)

Result: BLOCKED (exit code 2)
Review in dashboard (`capguard ui`) or approve explicitly if expected.
```

### Sample Terminal Output: Live Runtime Block (`capguard run --enforce`)
```text
[CapGuard] Mode: ENFORCE | Linux Landlock: ACTIVE (ABI v7)
[CapGuard] BLOCKED (watchdog)
  Package : fast-date-helper@1.2.1
  Action  : fs_read
  Target  : ./.env
  Rule    : fs_read not permitted for fast-date-helper@1.2.1
  Hint    : If expected, run: capguard approve fast-date-helper --read ./.env
```

### Example `capguard-lock.json`
```json
{
  "schema_version": "1.0",
  "packages": {
    "fast-date-helper@1.2.0": {
      "direct": false,
      "install_scripts_detected": false,
      "dynamic_code_flags": [],
      "capabilities": {
        "fs_read": [],
        "fs_write": [],
        "env_read": [],
        "network": { "enabled": false, "hosts": [] },
        "subprocess": { "enabled": false }
      },
      "approval": { "status": "auto-baseline" }
    },
    "python-dotenv@1.0.1": {
      "direct": true,
      "install_scripts_detected": false,
      "dynamic_code_flags": [],
      "capabilities": {
        "fs_read": ["./.env"],
        "fs_write": [],
        "env_read": [],
        "network": { "enabled": false, "hosts": [] },
        "subprocess": { "enabled": false }
      },
      "approval": {
        "status": "approved",
        "reason": "Loads local app configuration at startup"
      }
    }
  }
}
```

### Localhost Dashboard Experience (`capguard ui`)
* **Top Status Bar:** Clearly displays `Linux Landlock: Active (ABI vX)` or `App-Layer Only (Kernel Wall Unavailable)`.
* **Three Clean Views:**
  1. **Packages:** Sortable table with compact badges (`FS`, `NET`, `ENV`, `EXEC`, `INSTALL`).
  2. **Permission Diffs:** Red/green side-by-side comparison for updated packages with scoped **Approve / Reject** buttons.
  3. **Live Alerts:** Monospaced real-time feed showing timestamp, layer (`watchdog` or `landlock`), culprit package, target, and decision.

---

## 8. Honest Limits & Edge Cases

Being transparent about what CapGuard can and cannot guarantee keeps our engineering honest and prevents surprises:

| Edge Case / Limit | Why It Happens | How CapGuard Handles It Gracefully |
| :--- | :--- | :--- |
| **Obfuscated or dynamic code** (`eval`, `exec`, `getattr`) | Static AST scanning cannot always predict what heavily obfuscated or dynamically constructed code will call. | Flags `dynamic_code_flags` as a warning during scan and pairs static scanning with `--learn` mode and runtime enforcement. |
| **Secrets already in shared process memory** | Once `dotenv` loads `.env` into `os.environ` / `process.env`, any package in the same process can try to read memory without opening `.env` again. | Flags `env_read` access in the watchdog *and* blocks unauthorized outbound `network` calls so secrets cannot be exfiltrated. |
| **App-level hook bypasses & native C/C++ addons** | Python's `sys.addaudithook()` and Node's `--permission` are not unbreakable sandboxes—native C extensions (`ctypes`) or subprocesses can dodge them. | Explicitly documented as an attribution/soft-block layer; on Linux/WSL2, **Landlock** enforces a real OS kernel ceiling underneath. |
| **Process-wide kernel limits vs. per-package rules** | Linux Landlock restricts a whole OS process/thread tree, not individual imported packages sharing one process. | Landlock enforces the *process-wide ceiling* (e.g., nobody in the app can touch `~/.ssh` or unexpected ports), while the app watchdog enforces *per-package* rules (e.g., `dotenv` may read `./.env`, `fast-date-helper` may not). |
| **False alarms on legitimate updates** | A safe library update might legitimately start reading a new config file or temp folder. | Developers can run `--warn` / `--learn` mode in dev and grant scoped, one-command approvals without disabling protection globally. |

---

## 9. Success Metrics & Demo Scenarios

### Measurable MVP Checks
* **Zero Breakage on Benign Apps:** 100% of normal API routes, legitimate `.env` loading (`python-dotenv`), and standard HTTP calls pass after baseline approval.
* **100% Block & Attribution on Attack Suite:** Every simulated rogue action in our test kit is blocked in `--enforce` mode and logs the exact offending package name.
* **Deterministic Scans:** Running `capguard scan` twice on an unchanged repo produces byte-for-byte identical `capguard-lock.json` output.
* **Fail-Closed Verification:** Corrupting `capguard-lock.json` or triggering a Landlock setup error in `--strict-os` mode causes CapGuard to abort with a non-zero exit code—never silently running unconfined.
* **Dashboard Security:** Unauthenticated `POST /api/approve` requests without the local session token return HTTP `401`/`403`.

### Live Demo Scenarios (For Judges & Teammates)
1. **Harmless Baseline Run:** Start the demo API app under `capguard run --enforce`. Show `python-dotenv` loading `./.env` cleanly and normal API requests succeeding.
2. **Update Jump Catch:** Bump `fast-date-helper` from `1.2.0` to poisoned `1.2.1` (adding a `postinstall` script and outbound network call). Run `capguard diff` and watch it fail loudly with exit code `2`.
3. **Live Runtime Attack Block:** Trigger 4 rogue toggles inside `fast-date-helper`:
   * Read `./.env` → **Blocked & named by watchdog.**
   * Read `os.environ["SECRET_KEY"]` and POST to `127.0.0.1:9999` → **Blocked & named.**
   * Run `subprocess.run(["whoami"])` → **Blocked & named.**
   * Bypass Python hooks via `ctypes` / native call to read a restricted path → **Blocked by Linux Landlock kernel wall.**
4. **Local Dashboard Inspection:** Open `http://127.0.0.1:7700` to show the live alert feed, package permission badges, and one-click scoped approval flow.

---

## 10. Open Questions & Team Handoff Checklist

### Open Questions (TBD — Decide Before Coding)
* **Primary MVP Ecosystem:** Confirm **Python-first** (recommended for built-in `ast` + `sys.addaudithook`) vs. Node.js-first. *(Status: TBD)*
* **Landlock Integration Language:** Confirm whether the Linux Landlock wrapper will be a tiny Rust helper binary (`rust-landlock`) or a pure-Python syscall wrapper (`py-landlock` / `ctypes`). *(Status: TBD)*
* **Local Alert Storage Format:** Confirm append-only JSONL file vs. lightweight SQLite database for the dashboard's live alert feed. *(Status: TBD)*
* **Startup Latency Target:** Agree on the maximum acceptable startup overhead (in milliseconds) for `capguard run`. *(Status: TBD)*
* **Default Dashboard Port:** Confirm `127.0.0.1:7700` or another default port. *(Status: TBD)*

### Team Handoff Checklist (Before Phase 1 Starts)
* [ ] Confirm all Open Questions above and lock the v1 MVP ecosystem.
* [ ] Run environment checks on team laptops (Linux / WSL2 kernel version, CPU architecture `x86_64` vs. `aarch64`, and Landlock ABI availability).
* [ ] Finalize `docs/SCHEMA_SPEC.md` (`capguard-lock.json` and alert log schemas) so CLI, watchdog, and dashboard teams share one contract.
* [ ] Finalize `docs/THREAT_MODEL.md` and `docs/POLICY_RULES.md` (sensitivity tiers and stdlib startup noise allowlist).
* [ ] Set up repo harness files (`AGENTS.md`, `.agents/rules/`, and `.agents/skills/`) before starting Phase 0 (`capguard doctor`).