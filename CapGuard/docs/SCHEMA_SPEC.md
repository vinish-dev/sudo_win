# CapGuard — Canonical Schema & API Specification (`SCHEMA_SPEC.md`)

> **Document Purpose:** Single source of truth for all data contracts across `scanner/`, `installer/`, `policy/`, `watchdog/`, `sandbox/`, `store/`, and `ui/`.
> **Alignment:** Strictly aligned with `PRD.md`, `ARCHITECTURE.md`, and `THREAT_MODEL.md`.
> **Security Rule:** Raw secret values (e.g., `.env` file contents, `os.environ` / `process.env` values, auth headers, or private keys) **must never** appear in any schema, log event, diff report, or API payload.

---

## 1. Versioning & Evolution Rules

All CapGuard lockfiles and structured reports carry a top-level `schema_version` string formatted as `"<major>.<minor>"`, starting at `"1.0"`.

| Version Change | Meaning | `policy/` Loader Behavior |
| :--- | :--- | :--- |
| **Major (`1.x` → `2.0`)** | Breaking change: renamed/removed fields, altered enum semantics, or stricter security invariants. | **Fail-closed:** Reject immediately with exit code `1` (`SCHEMA_VERSION_UNSUPPORTED`). Never attempt best-effort parsing. |
| **Minor (`1.0` → `1.1`)** | Backward-compatible addition of optional fields or new enum values with safe defaults. | **Accept:** Ignore unrecognized optional keys only when `major == 1`, log a deprecation/version notice to `stderr`, and preserve existing fields on read. |
| **Missing / Malformed** | `schema_version` is `null`, absent, or not matching `^[0-9]+\.[0-9]+$`. | **Fail-closed:** Abort with exit code `1` (`SCHEMA_VALIDATION_ERROR`). |

---

## 2. `capguard-lock.json` Canonical Schema

### 2.1 Top-Level Fields

| Field | Type | Required | Description / Constraints |
| :--- | :--- | :--- | :--- |
| `schema_version` | `string` | Yes | Must be `"1.0"`. |
| `generated_at_utc` | `string` (ISO-8601 UTC) | Yes | Millisecond precision UTC timestamp (`YYYY-MM-DDTHH:MM:SS.sssZ`). Updated **only** when a package entry actually changes (see Section 3). |
| `ecosystem` | `enum` | Yes | `"python" \| "node" \| "mixed"`. |
| `project_root_hash` | `string` | Yes | `"sha256-<64-hex>"` hash of the normalized workspace path + manifest fingerprint. |
| `packages` | `object` (`map<string, PackageEntry>`) | Yes | Map keyed by canonical `name@version` (e.g., `"python-dotenv@1.0.1"`, `"@org/pkg@1.2.3"`). Empty object `{}` if no dependencies. |

### 2.2 Per-Package Entry (`PackageEntry`)

| Field | Type | Required | Nullability / Empty Rule | Description |
| :--- | :--- | :--- | :--- | :--- |
| `direct` | `boolean` | Yes | Non-null | `true` if declared directly in project manifest (`pyproject.toml`, `requirements.txt`, `package.json`); `false` if transitive. |
| `source` | `object` | Yes | Non-null | `{ "registry": string, "resolved_url": string, "integrity_hash": string \| null }`. `resolved_url` may be an HTTPS URL or normalized local path (`./vendor/...`). `integrity_hash` uses `"sha256-..."` or `"sha512-..."` (or `null` for local editable installs). |
| `install_scripts_detected` | `array<string>` | Yes | `[]` if none (never `null`) | Detected install-time hooks, e.g., `["setup.py"]`, `["preinstall", "postinstall"]`. |
| `dynamic_code_flags` | `array<enum>` | Yes | `[]` if none (never `null`) | Subset of: `"eval"`, `"exec"`, `"ctypes"`, `"importlib"`, `"new_function"`, `"native_addon"`. |
| `capabilities` | `object` | Yes | Non-null | Scoped OS capability grants (see Section 2.3). |
| `approval` | `object` | Yes | Non-null | `{ "status": "auto-baseline" \| "approved" \| "blocked", "approved_at": string \| null, "approved_by_note": string \| null, "reason": string }`. `approved_at` is ISO-8601 UTC when `status == "approved"`, else `null`. |

### 2.3 `capabilities` Object

| Field | Type | Required | Empty / Default Rule | Description |
| :--- | :--- | :--- | :--- | :--- |
| `fs_read` | `array<string>` | Yes | `[]` means none | Scoped POSIX path/glob patterns (never a bare boolean). Wildcard `"*"` or `"/"` is **forbidden**. Example: `["./.env"]`. |
| `fs_write` | `array<string>` | Yes | `[]` means none | Scoped POSIX path/glob patterns. Wildcard `"*"` or `"/"` is **forbidden**. |
| `env_read` | `object` | Yes | Non-null | `{ "allow": array<string>, "deny_sensitive": boolean }`. `allow` lists explicit env var keys (e.g., `["NODE_ENV", "PORT"]`; `[]` if none). `deny_sensitive` defaults to `true`. |
| `network` | `object` | Yes | Non-null | `{ "enabled": boolean, "allow_hosts": array<string> }`. When `enabled: false`, `allow_hosts` **must** be `[]`. Entries use `"host:port"` or `"domain"` (e.g., `"api.stripe.com:443"`). |
| `subprocess` | `object` | Yes | Non-null | `{ "enabled": boolean, "allow_executables": array<string> }`. When `enabled: false`, `allow_executables` **must** be `[]`. Lists allowed binary names/paths. |

### 2.4 Formal JSON Schema (Draft 2020-12)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://capguard.local/schemas/lockfile-1.0.json",
  "title": "CapGuard Lockfile",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema_version", "generated_at_utc", "ecosystem", "project_root_hash", "packages"],
  "properties": {
    "schema_version": { "type": "string", "const": "1.0" },
    "generated_at_utc": { "type": "string", "format": "date-time" },
    "ecosystem": { "type": "string", "enum": ["python", "node", "mixed"] },
    "project_root_hash": { "type": "string", "pattern": "^sha256-[0-9a-f]{64}$" },
    "packages": {
      "type": "object",
      "propertyNames": { "pattern": "^(@[a-z0-9._-]+/)?[a-zA-Z0-9._-]+@[^\\s]+$" },
      "additionalProperties": { "$ref": "#/$defs/PackageEntry" }
    }
  },
  "$defs": {
    "PackageEntry": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "direct",
        "source",
        "install_scripts_detected",
        "dynamic_code_flags",
        "capabilities",
        "approval"
      ],
      "properties": {
        "direct": { "type": "boolean" },
        "source": {
          "type": "object",
          "additionalProperties": false,
          "required": ["registry", "resolved_url", "integrity_hash"],
          "properties": {
            "registry": { "type": "string", "minLength": 1 },
            "resolved_url": { "type": "string", "minLength": 1 },
            "integrity_hash": {
              "type": ["string", "null"],
              "pattern": "^sha(256|512)-[A-Za-z0-9+/=_-]+$"
            }
          }
        },
        "install_scripts_detected": {
          "type": "array",
          "items": { "type": "string", "minLength": 1 },
          "uniqueItems": true
        },
        "dynamic_code_flags": {
          "type": "array",
          "items": {
            "type": "string",
            "enum": ["eval", "exec", "ctypes", "importlib", "new_function", "native_addon"]
          },
          "uniqueItems": true
        },
        "capabilities": {
          "type": "object",
          "additionalProperties": false,
          "required": ["fs_read", "fs_write", "env_read", "network", "subprocess"],
          "properties": {
            "fs_read": { "type": "array", "items": { "type": "string", "minLength": 1, "not": { "enum": ["*", "/"] } }, "uniqueItems": true },
            "fs_write": { "type": "array", "items": { "type": "string", "minLength": 1, "not": { "enum": ["*", "/"] } }, "uniqueItems": true },
            "env_read": {
              "type": "object",
              "additionalProperties": false,
              "required": ["allow", "deny_sensitive"],
              "properties": {
                "allow": { "type": "array", "items": { "type": "string", "minLength": 1, "not": { "const": "*" } }, "uniqueItems": true },
                "deny_sensitive": { "type": "boolean", "default": true }
              }
            },
            "network": {
              "type": "object",
              "additionalProperties": false,
              "required": ["enabled", "allow_hosts"],
              "properties": {
                "enabled": { "type": "boolean" },
                "allow_hosts": { "type": "array", "items": { "type": "string", "minLength": 1, "not": { "const": "*" } }, "uniqueItems": true }
              }
            },
            "subprocess": {
              "type": "object",
              "additionalProperties": false,
              "required": ["enabled", "allow_executables"],
              "properties": {
                "enabled": { "type": "boolean" },
                "allow_executables": { "type": "array", "items": { "type": "string", "minLength": 1, "not": { "const": "*" } }, "uniqueItems": true }
              }
            }
          }
        },
        "approval": {
          "type": "object",
          "additionalProperties": false,
          "required": ["status", "approved_at", "approved_by_note", "reason"],
          "properties": {
            "status": { "type": "string", "enum": ["auto-baseline", "approved", "blocked"] },
            "approved_at": { "type": ["string", "null"], "format": "date-time" },
            "approved_by_note": { "type": ["string", "null"] },
            "reason": { "type": "string" }
          }
        }
      }
    }
  }
}
```

### 2.5 Concrete Example (`capguard-lock.json`)

```json
{
  "schema_version": "1.0",
  "generated_at_utc": "2026-12-20T13:25:00.000Z",
  "ecosystem": "python",
  "project_root_hash": "sha256-9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "packages": {
    "date-helper@2.1.0": {
      "direct": false,
      "source": {
        "registry": "pypi",
        "resolved_url": "https://files.pythonhosted.org/packages/date_helper-2.1.0-py3-none-any.whl",
        "integrity_hash": "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
      },
      "install_scripts_detected": [],
      "dynamic_code_flags": [],
      "capabilities": {
        "fs_read": [],
        "fs_write": [],
        "env_read": {
          "allow": [],
          "deny_sensitive": true
        },
        "network": {
          "enabled": false,
          "allow_hosts": []
        },
        "subprocess": {
          "enabled": false,
          "allow_executables": []
        }
      },
      "approval": {
        "status": "auto-baseline",
        "approved_at": null,
        "approved_by_note": null,
        "reason": "Pure utility package with zero OS capability signals"
      }
    },
    "python-dotenv@1.0.1": {
      "direct": true,
      "source": {
        "registry": "pypi",
        "resolved_url": "https://files.pythonhosted.org/packages/python_dotenv-1.0.1-py3-none-any.whl",
        "integrity_hash": "sha256-f7b63ef50f1b690dddf550d03497b66d609393b40b564ed0d674909a68ebf16a"
      },
      "install_scripts_detected": [],
      "dynamic_code_flags": [],
      "capabilities": {
        "fs_read": [
          "./.env"
        ],
        "fs_write": [],
        "env_read": {
          "allow": [],
          "deny_sensitive": true
        },
        "network": {
          "enabled": false,
          "allow_hosts": []
        },
        "subprocess": {
          "enabled": false,
          "allow_executables": []
        }
      },
      "approval": {
        "status": "approved",
        "approved_at": "2026-12-20T13:20:00.000Z",
        "approved_by_note": "Approved via CLI for local startup config",
        "reason": "Loads application environment variables from ./.env at startup"
      }
    }
  }
}
```

---

## 3. Normalization & Deterministic Serialization Rules

To ensure byte-for-byte deterministic Git diffs across repeated `capguard scan` runs:

1. **Lexicographical Sorting (ASCII byte order):**
   * Sort all keys inside `packages` (`name@version`) ascending.
   * Sort all string arrays ascending and deduplicate: `install_scripts_detected`, `dynamic_code_flags`, `fs_read`, `fs_write`, `env_read.allow`, `network.allow_hosts`, and `subprocess.allow_executables`.
2. **Path Normalization:**
   * Convert all Windows backslashes (`\`) to POSIX forward slashes (`/`).
   * Anchor all workspace-relative paths to `./` (e.g., `.env` → `./.env`, `data/cache` → `./data/cache`).
   * Strip trailing slashes (except root, which is forbidden in grants anyway) and collapse redundant segments (`./a/../.env` → `./.env`).
3. **JSON Formatting & Stable Timestamps:**
   * Encode strictly as **UTF-8** (no BOM), **2-space indentation**, LF (`\n`) line endings, and a single trailing newline (`\n`).
   * **No volatile timestamp churn:** If a re-scan produces an identical `packages` map, `generated_at_utc` **must not** be updated and `capguard-lock.json` must remain untouched on disk.

---

## 4. Alert & Audit Event Schema (`store/` — JSONL & SQLite)

### 4.1 Event Object Fields

| Field | Type | Required | Constraints / Description |
| :--- | :--- | :--- | :--- |
| `event_id` | `string` (UUIDv7 or UUIDv4) | Yes | Unique event identifier (UUIDv7 recommended for chronological sorting). |
| `timestamp_utc` | `string` (ISO-8601 UTC) | Yes | Millisecond precision UTC, e.g., `"2026-12-20T13:25:00.123Z"`. |
| `mode` | `enum` | Yes | `"learn" \| "warn" \| "enforce" \| "kernel"`. |
| `layer` | `enum` | Yes | `"watchdog" \| "landlock" \| "scanner" \| "installer"`. |
| `package` | `string` | Yes | Canonical `name@version`, `"__app__"`, or `"__unknown__"`. |
| `action` | `enum` | Yes | `"fs_read" \| "fs_write" \| "env_read" \| "network_connect" \| "subprocess_exec" \| "install_script"`. |
| `target` | `string` | Yes | Normalized path (`"./.env"`), env var **key name only** (`"API_KEY"`), `"host:port"` (`"127.0.0.1:9999"`), or command string. **Never log secret values.** |
| `decision` | `enum` | Yes | `"allow" \| "warn" \| "block"`. |
| `stack_summary` | `array<Frame>` | Yes | Sanitized array of `{ "file": string, "line": integer, "function": string }`, capped at **max depth 10** (`[]` if unavailable). |
| `rule_matched` | `string \| null` | Yes | Matched rule identifier (e.g., `"pkg:python-dotenv@1.0.1:fs_read:./.env"`), or `null` if default-denied. |

### 4.2 Append-Only JSONL Line Example

```json
{"event_id":"019483b2-7c10-7a40-9e12-4f8a9c1b2d3e","timestamp_utc":"2026-12-20T13:25:00.123Z","mode":"enforce","layer":"watchdog","package":"date-helper@2.1.0","action":"fs_read","target":"./.env","decision":"block","stack_summary":[{"file":"site-packages/date_helper/format.py","line":42,"function":"format_iso"},{"file":"app/routes.py","line":18,"function":"get_orders"}],"rule_matched":null}
```

### 4.3 Matching SQLite DDL

```sql
CREATE TABLE IF NOT EXISTS capguard_events (
    event_id       TEXT PRIMARY KEY,
    timestamp_utc  TEXT NOT NULL,
    mode           TEXT NOT NULL CHECK (mode IN ('learn', 'warn', 'enforce', 'kernel')),
    layer          TEXT NOT NULL CHECK (layer IN ('watchdog', 'landlock', 'scanner', 'installer')),
    package        TEXT NOT NULL,
    action         TEXT NOT NULL CHECK (action IN (
                       'fs_read', 'fs_write', 'env_read',
                       'network_connect', 'subprocess_exec', 'install_script'
                   )),
    target         TEXT NOT NULL,
    decision       TEXT NOT NULL CHECK (decision IN ('allow', 'warn', 'block')),
    stack_summary  TEXT NOT NULL, -- JSON-encoded array of {file, line, function}
    rule_matched   TEXT           -- NULL if default-denied
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp_utc ON capguard_events (timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS idx_events_package       ON capguard_events (package);
CREATE INDEX IF NOT EXISTS idx_events_decision      ON capguard_events (decision);
```

---

## 5. Permission-Jump Diff Report Schema

Produced by `capguard diff` and `installer/` when comparing an existing `capguard-lock.json` against a new scan or staged update.

```json
{
  "schema_version": "1.0",
  "generated_at_utc": "2026-12-20T13:30:00.000Z",
  "has_blocking_jumps": true,
  "max_severity": "CRITICAL",
  "summary": {
    "added_packages": 0,
    "removed_packages": 0,
    "upgraded_packages": 1,
    "unapproved_jumps": 1
  },
  "added": [],
  "removed": [],
  "changes": [
    {
      "package_name": "date-helper",
      "previous_version": "2.1.0",
      "new_version": "2.1.1",
      "direct": false,
      "severity": "CRITICAL",
      "newly_requested_capabilities": [
        {
          "action": "network_connect",
          "added_values": ["evil.example:443"],
          "severity": "CRITICAL"
        },
        {
          "action": "install_script",
          "added_values": ["postinstall"],
          "severity": "CRITICAL"
        }
      ],
      "new_dynamic_code_flags": ["eval"],
      "requires_approval": true
    }
  ]
}
```

* `severity` / `max_severity` enum: `"NONE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"`.
* `has_blocking_jumps`: `true` whenever any entry has `requires_approval: true` (causes `capguard diff` / `install` to exit with code **`2`**).

---

## 6. Local Dashboard REST API Contract (`ui/` — FastAPI ↔ React)

* **Base URL:** `http://127.0.0.1:<port>` (default port `7700`, TBD; binding to `0.0.0.0` is strictly forbidden).
* **Security Headers (per `THREAT_MODEL.md`):**
  * Every request must carry a valid loopback `Host` header (`127.0.0.1:<port>` or `localhost:<port>`); otherwise return HTTP `403`.
  * All mutating requests (`POST`) must include `X-CapGuard-Token: <64-hex-session-token>` and a matching `Origin: http://127.0.0.1:<port>`.

### 6.1 Standard Error Envelope

All `4xx` / `5xx` responses return JSON matching:

```json
{
  "error_code": "INVALID_SESSION_TOKEN",
  "message": "Missing or invalid X-CapGuard-Token header.",
  "details": {}
}
```

### 6.2 Endpoints

#### `GET /api/packages`
Returns all packages from `capguard-lock.json`, capability summaries, approval statuses, and current OS sandbox posture.

* **Response (`200 OK`):**
```json
{
  "schema_version": "1.0",
  "sandbox_posture": {
    "os": "linux",
    "landlock_active": true,
    "landlock_abi": 7,
    "label": "Linux Landlock: Active (ABI v7)"
  },
  "packages": [
    {
      "id": "python-dotenv@1.0.1",
      "direct": true,
      "badges": ["FS_READ"],
      "dynamic_code_flags": [],
      "install_scripts_detected": [],
      "capabilities": {
        "fs_read": ["./.env"],
        "fs_write": [],
        "env_read": { "allow": [], "deny_sensitive": true },
        "network": { "enabled": false, "allow_hosts": [] },
        "subprocess": { "enabled": false, "allow_executables": [] }
      },
      "approval": {
        "status": "approved",
        "approved_at": "2026-12-20T13:20:00.000Z",
        "approved_by_note": "Approved via CLI for local startup config",
        "reason": "Loads application environment variables from ./.env at startup"
      }
    }
  ]
}
```

#### `GET /api/diffs`
Returns pending permission-jump diffs awaiting human review.

* **Response (`200 OK`):** Returns the exact **Permission-Jump Diff Report Schema** from Section 5.

#### `GET /api/alerts`
Supports both **polling** (`Accept: application/json`) and **Server-Sent Events** (`Accept: text/event-stream`).

* **Query Parameters:**
  * `since` (`string`, optional): ISO-8601 UTC timestamp; returns only events strictly newer than `since`.
  * `limit` (`integer`, optional, default `100`, max `500`).
  * `decision` (`enum`, optional): `"allow" | "warn" | "block"`.
  * `package` (`string`, optional): filter by exact `name@version`.
* **Polling Response (`200 OK`, `application/json`):**
```json
{
  "events": [
    {
      "event_id": "019483b2-7c10-7a40-9e12-4f8a9c1b2d3e",
      "timestamp_utc": "2026-12-20T13:25:00.123Z",
      "mode": "enforce",
      "layer": "watchdog",
      "package": "date-helper@2.1.0",
      "action": "fs_read",
      "target": "./.env",
      "decision": "block",
      "stack_summary": [
        { "file": "site-packages/date_helper/format.py", "line": 42, "function": "format_iso" }
      ],
      "rule_matched": null
    }
  ],
  "next_since": "2026-12-20T13:25:00.123Z"
}
```
* **SSE Response (`200 OK`, `text/event-stream`):**
```text
event: alert
id: 019483b2-7c10-7a40-9e12-4f8a9c1b2d3e
data: {"event_id":"019483b2-7c10-7a40-9e12-4f8a9c1b2d3e","timestamp_utc":"2026-12-20T13:25:00.123Z","mode":"enforce","layer":"watchdog","package":"date-helper@2.1.0","action":"fs_read","target":"./.env","decision":"block","stack_summary":[{"file":"site-packages/date_helper/format.py","line":42,"function":"format_iso"}],"rule_matched":null}

```

#### `POST /api/approve`
Atomically updates `capguard-lock.json` with a scoped approval for a single `name@version` and logs an audit entry to `store/`.

* **Required Headers:**
  * `Content-Type: application/json`
  * `X-CapGuard-Token: <session-token>`
  * `Origin: http://127.0.0.1:<port>`
* **Request Body:**
```json
{
  "package_id": "python-dotenv@1.0.1",
  "action": "fs_read",
  "target": "./.env",
  "reason": "Needed to load local configuration at startup",
  "approved_by_note": "Approved via local dashboard"
}
```
* **Success Response (`200 OK`):** Returns the updated `PackageEntry` object matching `GET /api/packages`.
* **Error Responses:**
  * `401 Unauthorized` (`INVALID_SESSION_TOKEN`): Missing or invalid `X-CapGuard-Token`.
  * `403 Forbidden` (`FORBIDDEN_ORIGIN_OR_HOST` / `WILDCARD_GRANT_FORBIDDEN`): Invalid `Host`/`Origin` header, or `target` attempts a forbidden wildcard (`"*"` or `"/"`).
  * `409 Conflict` (`LOCKFILE_VERSION_CONFLICT`): Target `package_id` no longer exists in `capguard-lock.json` or lockfile was concurrently modified.