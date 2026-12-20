# Phase 0 Prompt — Repo Skeleton, Schema Validator & `capguard doctor`

*(Start a fresh Antigravity / `agy` session in `/plan` mode and paste below)*

---

Read `AGENTS.md`, `docs/IMPLEMENTATION_PLAN.md` (Phase 0), `docs/SCHEMA_SPEC.md`, and `docs/ARCHITECTURE.md` (Section 5).

Execute **Phase 0 ONLY** (do not start Phase 1 scanner logic yet):

1. Create `pyproject.toml` targeting Python 3.11+ with `typer`, `pydantic>=2`, `fastapi`, `uvicorn`, `pytest`, `ruff`, and CLI entrypoint `capguard = "capguard.cli:app"`.
2. Implement `src/capguard/policy/models.py` and `src/capguard/policy/serializer.py`:
   - Enforce `SCHEMA_SPEC.md` (`schema_version == "1.0"`, fail-closed on unsupported major versions, reject null arrays, enforce POSIX path normalization, lexicographical key/array sorting, 2-space UTF-8 JSON with trailing newline, zero volatile timestamp churn on no-op writes).
3. Implement `src/capguard/sandbox/probe.py` and wire `capguard doctor` in `src/capguard/cli.py`:
   - Report OS, architecture (`uname -m`), Python version, `/sys/kernel/security/lsm` contents (on Linux), and live Landlock ABI version via `syscall(444, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` without crashing on non-Linux hosts.
4. Add unit tests in `tests/unit/test_schema_validator.py` and `tests/unit/test_probe.py`.

Verification before finishing:
- Run `pip install -e ".[dev]"`, `ruff check src tests`, `pytest tests/unit -v`, and `capguard doctor`.
- Present a concise summary and wait for my `/diff` review before making granular Git commits.
