# Phase 3 Prompt — Safe Staged Installer (`capguard install`)

*(Start a fresh Antigravity / `agy` session in `/plan` mode and paste below)*

---

Read `AGENTS.md`, `docs/IMPLEMENTATION_PLAN.md` (Phase 3), `docs/ARCHITECTURE.md` (Section 1), `docs/THREAT_MODEL.md` (Scenario 2), and `docs/TEST_ATTACK_PLAN.md` (`ATK-04`).

Execute **Phase 3 ONLY**:

1. Build `src/capguard/installer/staging.py`:
   - Stage candidate packages into an isolated temp directory without executing build/install scripts (download wheel/sdist archive and extract safely with zip-slip/tar-slip path traversal validation).
   - Run `scanner/` and `policy/` diffing on the staged package *before* installation.
   - Detect `setup.py` / lifecycle hooks and permission jumps; pause and exit code `2` when `HIGH`/`CRITICAL` findings exist unless explicitly approved.
2. Wire `capguard install <pkg_spec>` in `src/capguard/cli.py`.
3. Build `tests/attacks/test_installer_gate.py` implementing `ATK-04`:
   - Create a local sdist fixture `date-helper@1.0.1` whose `setup.py` writes `/tmp/capguard_pwned` if executed.
   - Prove `capguard install` detects `install_scripts_detected: ["setup.py"]` and `CRITICAL` jump, exits `2`, and `/tmp/capguard_pwned` does NOT exist.

Run `ruff check src tests`, `pytest -v`, and the `review-security-boundary` skill before stopping for my review.
