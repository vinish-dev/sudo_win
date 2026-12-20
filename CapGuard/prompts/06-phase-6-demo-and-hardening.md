# Phase 6 Prompt — 90-Second Stage Demo & Final Red-Team Verification

*(Start a fresh Antigravity / `agy` session in `/plan` mode and paste below)*

---

Read `AGENTS.md`, `docs/IMPLEMENTATION_PLAN.md` (Phase 6), `docs/TEST_ATTACK_PLAN.md`, and `README.md`.

Execute **Phase 6 ONLY**:

1. Build `demo/run_demo.sh` (executable, clean colored terminal headings, zero flaky external network dependencies):
   - Step 1: `capguard doctor` (show live Linux Landlock ABI).
   - Step 2: `capguard scan` + run benign `demo_app` under `capguard run --enforce` (`python-dotenv` reads `./.env`, API returns `200`, `0` blocks).
   - Step 3: Introduce poisoned `date-helper@1.0.1` -> run `capguard diff` (shows red `CRITICAL` jump, exits `2`).
   - Step 4: Trigger live attack (`ATK-01`, `ATK-02`, `ATK-03`) against local mock attacker `127.0.0.1:9999` -> show instant blocks naming `date-helper@1.0.1` and streaming live to `capguard ui`.
   - Step 5: Run `ATK-05` (`ctypes` hook bypass) -> prove Linux Landlock catches it with `EACCES`.
2. Update `README.md` with verified CLI examples, OS compatibility table, and honest security limits.
3. Run the `run-attack-suite` skill AND the `review-security-boundary` skill across the entire repo.

Report the complete verification matrix and confirm `ruff check src tests` and `pytest -v` pass 100%.
