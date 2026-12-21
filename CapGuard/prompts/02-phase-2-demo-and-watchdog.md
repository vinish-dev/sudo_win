# Phase 2 Prompt — Demo App, Attack Fixtures & Runtime Watchdog (`capguard run`)

*(Start a fresh Antigravity / `agy` session in `/plan` mode and paste below)*

---

Read `AGENTS.md`, `docs/IMPLEMENTATION_PLAN.md` (Phase 2), `docs/ARCHITECTURE.md` (Sections 2, 3, 4, 6), `docs/THREAT_MODEL.md`, `docs/POLICY_RULES.md` (Sections 4–5), and `docs/TEST_ATTACK_PLAN.md`.

Execute **Phase 2 ONLY**:

1. Build `src/capguard/store/jsonl_store.py`:
   - Open `.capguard/events.jsonl` in parent process with `O_WRONLY | O_APPEND | O_CREAT` (`0600`), pass inheritable `CAPGUARD_LOG_FD` to child, write single-line UTF-8 JSONL matching `AuditEvent` in `SCHEMA_SPEC.md`, and never persist raw secret values.
2. Build `src/capguard/watchdog/attribution.py`, `hook.py`, and `bootstrap.py`:
   - Implement the exact stack-frame resolution algorithm (`site-packages` + `importlib.metadata.packages_distributions()`, editable installs, stdlib skipping, `os.path.commonpath()` for `__app__`, fail-closed `__unknown__`).
   - Implement startup/stdlib read-only noise suppression from `POLICY_RULES.md`.
   - Implement `--learn`, `--warn`, and `--enforce` modes with **log-before-abort** guaranteed before raising `PermissionError`.
3. Wire `capguard run [--learn|--warn|--enforce] [--strict-os] -- <cmd>` in `src/capguard/cli.py` (printing loud banner on non-Linux / pre-Phase-4 until Landlock lands).
4. Create `tests/fixtures/demo_app/` (benign FastAPI app with `python-dotenv`, `clean-http-client`, `date-helper@1.0.0`), malicious `date-helper@1.0.1` fixtures, and `tests/attacks/test_watchdog_attacks.py` proving BOTH control runs (attack succeeds unconfined) and protected runs (blocked + attributed + logged) for `ATK-01`, `ATK-02`, `ATK-03`, plus `NEG-01`, `NEG-02`, `NEG-04`, `NEG-05`.
   - If not yet in `pyproject.toml`, add `fastapi` (and `python-dotenv`) to `[project.optional-dependencies]` `dev` and install into the project `.venv` (never the system environment).

Run `ruff check src tests`, `pytest tests/unit tests/attacks -v`, and invoke the `review-security-boundary` skill before stopping for my review.
