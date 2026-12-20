---
trigger: always_on
---

# CapGuard Mandatory Security Invariants

Apply these checks on every code edit across the entire repository:

1. **Fail-Closed Policy:** Never catch broad `Exception` to silently allow an action or skip enforcement. Any invalid lockfile, schema mismatch, or unattributed `__unknown__` caller in `--enforce` mode MUST block or abort with the documented exit code (`1`, `2`, or `3`).
2. **Log-Before-Abort:** Whenever `watchdog/` blocks an operation, flush the JSONL `AuditEvent` to the append-only FD *before* raising `PermissionError`.
3. **Zero Secret Leakage:** Sanitize all `target` and `stack_summary` fields so file contents and `os.environ` values are NEVER persisted to logs or returned over HTTP.
4. **Boundary-Safe Path Matching:** Never use `path.startswith(root)` to verify directory containment; use normalized `os.path.commonpath([root, candidate]) == root`.
5. **Version-Pinned Scoped Approvals:** Reject wildcard targets (`*`, `**`, `/`) in CLI and API approval flows. Require explicit `confirm_critical` for all `CRITICAL` targets per `docs/POLICY_RULES.md`.
6. **Deterministic Lockfile Output:** Keep `capguard-lock.json` lexicographically sorted (keys and arrays), POSIX-slash normalized, 2-space indented, with zero timestamp churn on no-op scans.
