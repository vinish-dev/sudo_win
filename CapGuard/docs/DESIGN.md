# CapGuard — Minimalist Localhost UI Specification (`DESIGN.md`)

> **Document Purpose:** Utilitarian UI/UX specification for `ui/frontend/` (React + Tailwind CSS) served locally on `http://127.0.0.1:7700`. Written so human developers and AI coding agents (`agy` / Antigravity) build a crisp, high-signal security console with zero SaaS bloat.
> **Alignment:** Strictly aligned with `PRD.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `SCHEMA_SPEC.md`, and `POLICY_RULES.md`.

---

## 1. Design Philosophy & Anti-Bloat Rules

CapGuard is a **local security instrument**, not a marketing dashboard. Every pixel must help a developer answer three questions in under 5 seconds: *What can my packages touch? What just jumped on update? What got blocked right now?*

### Strictly Forbidden UI Elements
* **No decorative charts:** Zero pie charts, donut graphs, sparklines, or fake "Security Score: 92/100" gauges.
* **No marketing or SaaS fluff:** Zero hero banners, onboarding carousels, "Upgrade to Pro" badges, or decorative illustrations.
* **No hidden truncation on security data:** Never hide full file paths (`./.env`), hostnames (`127.0.0.1:9999`), or package versions (`date-helper@2.1.1`) behind vague summaries.
* **No global "Approve All" or "Disable Firewall" buttons:** Every approval control must be scoped to a single `name@version` + `action` + `target`.

---

## 2. Visual System (Typography, Colors & Badges)

### 2.1 Typography
* **UI Labels & Headings:** `Inter, ui-sans-serif, system-ui, sans-serif` (clean, tight tracking, `13px`–`14px` body).
* **Technical & Forensic Data:** `JetBrains Mono, ui-monospace, SFMono-Regular, monospace` (`12px`–`13px`) — **mandatory** for all package IDs, file paths, env keys, host:port targets, timestamps, exit codes, and stack frames.

### 2.2 High-Contrast Color Tokens (Neutral Light / Crisp Slate)
Use a high-contrast, utilitarian palette (default dark-slate terminal theme or clean monochrome light theme with WCAG AA $\ge 4.5:1$ contrast):

| Semantic Role | Surface / Background | Border | Text / Accent | Usage |
| :--- | :--- | :--- | :--- | :--- |
| **Canvas / Base** | `#0B0F14` | `#1F2937` | `#E5E7EB` | Main page background, table dividers |
| **Elevated Row / Modal** | `#111827` | `#374151` | `#F9FAFB` | Expanded rows, confirmation modal |
| **Active / Safe (`ALLOW` / `LOW`)** | `#052E16` | `#166534` | `#4ADE80` | `Linux Landlock: Active`, approved status, removed capabilities |
| **Warning (`WARN` / `MEDIUM`)** | `#451A03` | `#92400E` | `#FBBF24` | `App-Layer Only` pill, `WARN` alerts, `MEDIUM` diffs |
| **High Risk (`HIGH`)** | `#431407` | `#9A3412` | `#FB923C` | `HIGH` capability jumps, `NET` / `ENV` escalation |
| **Critical / Blocked (`BLOCK` / `CRITICAL`)** | `#450A0A` | `#991B1B` | `#F87171` | `BLOCK` decisions, `CRITICAL` jumps, `EXEC` / `INSTALL` / `.env` |
| **Muted / Metadata** | `transparent` | `#374151` | `#9CA3AF` | Secondary labels, `auto-baseline`, zero-capability packages |

### 2.3 Compact Capability Badges
Displayed inline inside the **Packages** table (fixed `11px` uppercase monospace, `2px 6px` padding, `4px` radius):

| Badge | Trigger Condition (`SCHEMA_SPEC.md`) | Color Role |
| :--- | :--- | :--- |
| `FS` | `fs_read.length > 0` or `fs_write.length > 0` | `MEDIUM` (or `CRITICAL` if matching `.env*` / `~/.ssh`) |
| `NET` | `network.enabled === true` | `HIGH` |
| `ENV` | `env_read.allow.length > 0` | `MEDIUM` / `HIGH` |
| `EXEC` | `subprocess.enabled === true` | `CRITICAL` |
| `INSTALL` | `install_scripts_detected.length > 0` | `CRITICAL` |
| `DYN` | `dynamic_code_flags.length > 0` (e.g., `eval`, `ctypes`) | `HIGH` / `CRITICAL` |
| `NONE` | Zero capabilities and zero flags | `Muted` |

---

## 3. Global Shell & Top Bar

A single, fixed `52px` top bar spans the viewport. No left sidebar is needed for 3 views.

```text
+---------------------------------------------------------------------------------------------+
| CapGuard   [ Packages (14) ]  [ Permission Diffs (1) ]  [ Live Alerts ● ]   [ OS Status ]   |
+---------------------------------------------------------------------------------------------+
```

* **Navigation Tabs (Exact 3 Views):**
  1. `Packages` — shows total package count from `capguard-lock.json`.
  2. `Permission Diffs` — shows a red numeric badge when `summary.unapproved_jumps > 0`.
  3. `Live Alerts` — shows a subtle green dot (`●`) when SSE (`text/event-stream`) is connected, or amber `Reconnecting...` when dropped.
* **Mandatory OS Status Pill (Top Right, Always Visible):**
  * **Linux / WSL2 with Landlock active:** `[ ● Linux Landlock: Active (ABI v7) ]` (Green token).
  * **Windows / macOS or Landlock unavailable:** `[ ▲ App-Layer Only (Kernel Wall Unavailable) ]` (Amber token, tooltip explaining that only app-level attribution/blocking is active).
* **Session Token Handling (`THREAT_MODEL.md`):**
  * On first load from `http://127.0.0.1:7700/?token=<HEX>`, React stores the token in `sessionStorage` and immediately scrubs `?token=...` from the browser address bar using `window.history.replaceState({}, "", "/")`.
  * Every `POST /api/approve` request attaches `X-CapGuard-Token: <HEX>`.

---

## 4. Exact 3 Views

### View 1: Packages (`GET /api/packages`)
A clean, sortable, dense table listing every dependency in `capguard-lock.json`.

* **Controls Bar:** Single search input (`Filter by package name...`), toggle pills (`All`, `Direct`, `Transitive`, `Needs Review`), and column sort indicators.
* **Table Columns:**
  1. **Package** (monospace `name@version`, sortable A–Z).
  2. **Dependency** (`Direct` or `Transitive` muted tag, sortable).
  3. **Capabilities** (compact `FS` / `NET` / `ENV` / `EXEC` / `INSTALL` / `DYN` badges).
  4. **Status** (`Approved`, `Auto-Baseline`, or `Blocked` pill, sortable).
  5. **Action** (`Inspect` chevron to expand row).
* **Expandable Row Detail:** Clicking any row reveals its exact scoped arrays (`fs_read`, `fs_write`, `env_read.allow`, `network.allow_hosts`, `subprocess.allow_executables`, `dynamic_code_flags`), `source.integrity_hash`, and `approval.reason` in clean key-value monospace rows.

### View 2: Permission Diffs (`GET /api/diffs` & `POST /api/approve`)
A focused, Git-diff-style review queue for pending updates or newly discovered capabilities.

* **Header Summary Strip:** One-line monospaced summary: `1 unapproved jump · Max Severity: CRITICAL · Exit Code: 2`.
* **Diff Card Layout (One per changed package):**
  ```text
  ┌─────────────────────────────────────────────────────────────────────────────────────────┐
  │ date-helper   2.1.0 -> 2.1.1   [TRANSITIVE ESCALATION]                  [ CRITICAL ]    │
  ├─────────────────────────────────────────────────────────────────────────────────────────┤
  │  + install_script   postinstall                                    [ Approve ] [ Deny ] │
  │  + network_connect  evil.example:443                               [ Approve ] [ Deny ] │
  │  + dynamic_code     eval                                           (flag — audit only)  │
  └─────────────────────────────────────────────────────────────────────────────────────────┘
  ```
* **Visual Diff Rules:**
  * Added / escalated capabilities use a red/amber left border and `+` prefix.
  * Removed / narrowed capabilities use a green left border and `-` prefix (marked `Safe Improvement`).
  * Each actionable jump has its own scoped **Approve** and **Reject** button—never a single button that blindly approves multiple `CRITICAL` jumps at once.

### View 3: Live Alerts (`GET /api/alerts` — SSE + Polling Fallback)
A real-time, monospaced forensic log stream showing every blocked, warned, or learned runtime event.

* **Controls Bar:** Decision filter pills (`All`, `BLOCK`, `WARN`, `ALLOW`), package filter input, and `Pause Stream` / `Resume` toggle.
* **Monospaced Table Columns:**
  1. **Timestamp (UTC)** (`13:25:00.123Z` — full ISO-8601 on hover).
  2. **Mode** (`enforce` / `warn` / `learn` / `kernel`).
  3. **Layer** (`watchdog` / `landlock` / `installer`).
  4. **Package** (`date-helper@2.1.0`, `__unknown__`, or `__app__`).
  5. **Action** (`fs_read`, `network_connect`, `subprocess_exec`, `env_read`, etc.).
  6. **Target** (`./.env`, `127.0.0.1:9999`, `whoami` — never raw secret values).
  7. **Decision** (high-contrast `BLOCK`, `WARN`, or `ALLOW` tag).
* **Expandable Stack Trace:** Clicking any alert row reveals its `stack_summary` (`file:line in function()`) and `rule_matched` (or `default-deny`).

---

## 5. `CRITICAL` / `HIGH` Scoped Approval Confirmation Modal

Clicking **Approve** on any `HIGH` or `CRITICAL` rule opens a mandatory confirmation modal before sending `POST /api/approve`.

```text
+-------------------------------------------------------------------------+
| Confirm Scoped Permission Approval                            [ CRITICAL ]|
+-------------------------------------------------------------------------+
| You are about to update capguard-lock.json with the following exact rule:|
|                                                                         |
|   Package :  python-dotenv@1.0.1   (exact version — re-reviews on bump) |
|   Action  :  fs_read                                                    |
|   Target  :  ./.env                (scoped path — no wildcards)         |
|                                                                         |
| Note / Reason (required for CRITICAL):                                  |
| [ Loads local app configuration at startup                            ] |
|                                                                         |
| This grants ONLY the exact target above. Network & exec remain blocked. |
|                                                                         |
|                               [ Cancel ]   [ Approve Scoped Rule ]      |
+-------------------------------------------------------------------------+
```

* The submit button (`Approve Scoped Rule`) remains **disabled** until a non-empty reason is entered for `CRITICAL` rules.
* On `409 Conflict` (`LOCKFILE_VERSION_CONFLICT`), display an inline banner: *"Lockfile changed on disk. Reload diffs before approving."*

---

## 6. Empty, Loading & Error States

| State | View | Exact UI Behavior & Copy |
| :--- | :--- | :--- |
| **Loading** | All 3 Views | Minimalist 3-row neutral skeleton shimmer (no spinning full-screen overlays). |
| **Empty — Packages** | `Packages` | `No packages found in capguard-lock.json. Run "capguard scan" in your project root to generate a baseline.` |
| **Empty — Diffs** | `Permission Diffs` | `All clear. No unapproved permission jumps detected against capguard-lock.json.` (Green checkmark icon). |
| **Empty — Alerts** | `Live Alerts` | `Listening for runtime events... Run your app with "capguard run --enforce -- <cmd>" to stream alerts here.` |
| **Auth Error (`401`)** | Global Banner | `Invalid or missing session token. Open the authenticated URL printed by "capguard ui" in your terminal.` |
| **Server Offline** | Global Banner | `Disconnected from local CapGuard API (127.0.0.1:7700). Restart "capguard ui" to reconnect.` |