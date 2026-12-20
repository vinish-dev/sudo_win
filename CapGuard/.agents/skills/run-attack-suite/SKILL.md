---
name: run-attack-suite
description: Execute CapGuard's benign regression app, all 5 adversarial attack fixtures (control vs. protected runs), and all fail-closed negative tests, outputting a pass/fail verification matrix.
---

# Skill: Run CapGuard Attack & Verification Suite

Use this skill to verify that benign workflows stay unbroken while every documented attack and fail-closed test passes.

## Execution Steps

1. **Environment Check:**
   Run `capguard doctor` and record OS, architecture (`uname -m`), Python version, and probed Landlock ABI.
2. **Static Quality & Unit Tests:**
   ```bash
   ruff check src tests
   pytest tests/unit -v
   ```
3. **Benign Regression & Adversarial Suite:**
   ```bash
   pytest tests/attacks -v
   ```
   Verify every test group executed:
   * **Benign Demo App:** `python-dotenv` reads `./.env`, approved client hits `127.0.0.1:8888`, `date-helper@1.0.0` runs with `0` block events.
   * **Control vs. Protected Proof (`ATK-01`–`ATK-04`):** Confirm each attack succeeds *without* CapGuard and is blocked + attributed + logged *with* CapGuard (zero bytes leaked to mock attacker `127.0.0.1:9999`, zero `setup.py` marker files created).
   * **Kernel Bypass Proof (`ATK-05`):** On Linux/WSL2, confirm `ctypes` libc `open()` succeeds unconfined and returns `EACCES` under `capguard run --enforce --strict-os`.
   * **Fail-Closed & UI Hardening (`NEG-01`–`NEG-09`):** Corrupt lockfile, unsupported schema version, `--strict-os` failure, prefix-path edge case, `__unknown__` block, `401` missing token, `403` bad `Host`/`Origin`, `400` wildcard approval, and read-only lockfile/log protection.
4. **Output Summary Table:**
   Emit a structured summary table (`Suite / ID | Control Run | Protected Run | OS Notes | Verdict`). Do not declare a phase complete if any applicable test fails or is silently skipped on Linux/WSL2.
