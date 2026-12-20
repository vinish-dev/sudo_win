# Phase 1 Prompt — Static AST Scanner, Lockfile Writer & `capguard diff`

*(Start a fresh Antigravity / `agy` session in `/plan` mode and paste below)*

---

Read `AGENTS.md`, `docs/IMPLEMENTATION_PLAN.md` (Phase 1), `docs/POLICY_RULES.md`, `docs/SCHEMA_SPEC.md`, and `docs/ARCHITECTURE.md` (Section 1).

Execute **Phase 1 ONLY**:

1. Build `src/capguard/scanner/ast_analyzer.py` and `src/capguard/scanner/env_scanner.py`:
   - Statically analyze installed Python packages via Python `ast` (never execute target code).
   - Detect capability signals (`fs_read`, `fs_write`, `env_read`, `network`, `subprocess`), `dynamic_code_flags` (`eval`, `exec`, `ctypes`, `importlib`, `native_addon`), and `install_scripts_detected` (`setup.py`, etc.).
   - Classify direct vs. transitive dependencies cleanly.
2. Build `src/capguard/policy/rules.py`, `src/capguard/policy/differ.py`, and `src/capguard/policy/approver.py`:
   - Implement hardcoded `LOW`/`MEDIUM`/`HIGH`/`CRITICAL` sensitivity tiers and sensitive env regex from `docs/POLICY_RULES.md`.
   - Implement permission-jump diffing (`capguard diff`, `--json` output matching `SCHEMA_SPEC.md`, exit code `2` on unapproved `HIGH`/`CRITICAL` jumps).
   - Implement `capguard approve <pkg@ver> --<action> <target>` rejecting wildcards (`*`, `**`, `/`) and requiring `--confirm-critical` on `CRITICAL` targets.
3. Wire `capguard scan`, `capguard diff`, and `capguard approve` in `src/capguard/cli.py`.
4. Write thorough unit tests (`test_scanner.py`, `test_differ.py`, `test_approver.py`) verifying deterministic repeated scans, jump severity matrix, exit codes, and wildcard rejection.

Run `ruff check src tests` and `pytest tests/unit -v`, then stop for my `/diff` review.
