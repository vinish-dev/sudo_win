# Phase 0 Prompt — Repo Skeleton, Schema Validator & `capguard doctor`

*(Start a fresh Antigravity / `agy` session in `/plan` mode and paste below)*

---

Read `AGENTS.md`, `docs/IMPLEMENTATION_PLAN.md` (Phase 0), `docs/SCHEMA_SPEC.md`, and `docs/ARCHITECTURE.md` (Section 5).

Execute **Phase 0 ONLY** (do not start Phase 1 scanner logic yet):

1. Create `pyproject.toml` targeting Python 3.11+ with `typer`, `pydantic>=2` (defer `fastapi` and `uvicorn` until Phase 2/Phase 5 when needed), `[project.optional-dependencies]` `dev = ["pytest", "ruff"]`, and CLI entrypoint `capguard = "capguard.cli:app"`.
2. Implement `src/capguard/policy/models.py` and `src/capguard/policy/serializer.py`:
   - Enforce `SCHEMA_SPEC.md` (`schema_version == "1.0"`, fail-closed on unsupported major versions, reject null arrays, enforce POSIX path normalization, lexicographical key/array sorting, 2-space UTF-8 JSON with trailing newline, zero volatile timestamp churn on no-op writes).
3. Implement `src/capguard/sandbox/probe.py` and wire `capguard doctor` in `src/capguard/cli.py`:
   - Report OS, architecture (`uname -m`), Python version, `/sys/kernel/security/lsm` contents (on Linux), and live Landlock ABI version via `syscall(444, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` **only on Linux** (handling `ENOSYS`/`EOPNOTSUPP` and reporting `unavailable` cleanly on non-Linux hosts like Windows/macOS without crashing).
4. Add unit tests in `tests/unit/test_schema_validator.py` and `tests/unit/test_probe.py`.

Verification before finishing (inside a project-local `.venv` — **never** install packages into the system Python environment):
- Create and use a local virtualenv (e.g., `python -m venv .venv`, then run commands via `.venv\Scripts\python -m ...` on Windows or `.venv/bin/...` on Linux/WSL2):
  - `python -m pip install -e ".[dev]"`
  - `ruff check src tests`
  - `pytest tests/unit -v`
  - `capguard doctor`
- Present a concise summary and wait for my `/diff` review before making granular Git commits.
