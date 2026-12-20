# Phase 4 Prompt — Linux Landlock Kernel Ceiling (`sandbox/`)

*(Start a fresh Antigravity / `agy` session in `/plan` mode inside WSL2 Ubuntu / Linux and paste below)*

---

Read `AGENTS.md`, `.agents/rules/linux-sandbox.md`, `docs/IMPLEMENTATION_PLAN.md` (Phase 4), `docs/ARCHITECTURE.md` (Sections 2, 3, 5), `docs/THREAT_MODEL.md` (Scenario 4 & 5), and `docs/TEST_ATTACK_PLAN.md` (`ATK-05`, `NEG-03`, `NEG-09`).

Execute **Phase 4 ONLY**:

1. Build `src/capguard/sandbox/landlock_linux.py`:
   - Implement Linux `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` and Landlock syscalls (`444`, `445`, `446` verified on `x86_64` and `aarch64`) via `ctypes` with exact struct packing.
   - Probe ABI at runtime and mask access flags strictly to probed ABI (v1–v7); NEVER assume UDP scoping below ABI v10.
   - Enforce **zero silent `best_effort` fallbacks**: unexpected kernel errors abort immediately with exit code `3`.
2. Build `src/capguard/sandbox/ruleset_builder.py` and integrate into `capguard run` strictly BEFORE importing target user/dependency code:
   - Compute process-wide union ceiling from `capguard-lock.json` + runtime read-only minimums.
   - Explicitly exclude write access to `capguard-lock.json` and `.capguard/` (logging continues via inherited `CAPGUARD_LOG_FD`).
   - Support `--strict-os` (exit `3` when kernel wall unavailable) and loud startup banner otherwise.
3. Implement `tests/attacks/test_landlock_bypass.py` verifying:
   - `ATK-05`: `ctypes` libc `open()` targeting an unapproved secret fixture succeeds unconfined and fails with `EACCES` under `capguard run --enforce --strict-os`.
   - `NEG-03`: Landlock init failure / unsupported OS with `--strict-os` aborts with exit `3`.
   - `NEG-09`: Child cannot overwrite `capguard-lock.json` or truncate `.capguard/events.jsonl`.

Run `capguard doctor`, `ruff check src tests`, `pytest -v`, and the `review-security-boundary` skill before stopping for my review.
