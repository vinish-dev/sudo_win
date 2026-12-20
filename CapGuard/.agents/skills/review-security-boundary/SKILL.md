---
name: review-security-boundary
description: Perform an adversarial security-boundary audit on CapGuard watchdog, installer, policy, sandbox, and UI changes to catch fail-open bugs, bypasses, and secret leaks.
---

# Skill: Review Security Boundary

Run this checklist after any modification to `policy/`, `scanner/`, `installer/`, `watchdog/`, `sandbox/`, `store/`, or `ui/`.

## Step-by-Step Audit Checklist

1. **Check for Fail-Open / Silent Fallbacks:**
   * Search modified files for `except Exception`, `pass`, `best_effort`, or default `return True` / `"allow"`.
   * Verify that any lockfile error exits `1`, any unapproved `HIGH`/`CRITICAL` diff exits `2`, and any `--strict-os` / Linux Landlock failure exits `3`.
2. **Verify Path & Boundary Safety:**
   * Search for `.startswith(` on filesystem paths. Replace any string prefix checks with normalized `os.path.commonpath()` boundary checks to prevent `/app` matching `/app2` or symlink escapes.
3. **Verify Log-Before-Abort & Secret Hygiene:**
   * Inspect `watchdog/` block paths: confirm `write_event()` + flush executes *before* `raise PermissionError`.
   * Confirm no `os.environ` value or `.env` file content is ever interpolated into `target`, `stack_summary`, or exception strings.
4. **Verify Privilege Ordering (`sandbox/`):**
   * Confirm `PR_SET_NO_NEW_PRIVS` and `landlock_restrict_self()` execute strictly before target app imports.
   * Confirm `capguard-lock.json` and `.capguard/` are NOT granted write permissions in the Landlock ruleset.
   * Confirm Landlock flags respect the probed ABI version (no UDP assumptions below ABI v10).
5. **Verify Control-Plane Hardening (`ui/`):**
   * Confirm server binds strictly to `127.0.0.1`.
   * Confirm `POST /api/approve` checks `X-CapGuard-Token` (constant-time), `Host`, `Origin`, wildcard rejection, and `confirm_critical`.
6. **Report Output:**
   Produce a concise Markdown table listing `Check | Status (PASS/FAIL) | File:Line | Action Needed`. Fix all `FAIL` items before committing.
