# CapGuard — Master AI Agent Instructions (`AGENTS.md`)

**CapGuard** is a 100% local-first dependency capability firewall (Python-first v1 MVP, language-agnostic `capguard-lock.json`) combining static AST scanning, safe no-script install staging, an in-process runtime watchdog (`sys.addaudithook`), a fail-closed Linux Landlock kernel ceiling, and a minimalist `127.0.0.1` FastAPI + React dashboard.

---

## 1. Authoritative Specification Map (Read Before Coding)

Always treat these files in `docs/` as the single source of truth—never invent conflicting schemas, CLI flags, or security claims:
* `docs/PRD.md` — Product scope, CLI UX, MVP cuts, explicit non-goals.
* `docs/ARCHITECTURE.md` — Module boundaries, numbered execution sequence, stack-frame attribution, Landlock ABI v1–v7 matrix.
* `docs/THREAT_MODEL.md` — Trust boundaries, 5 attack scenarios, PEP 578/551 & Landlock honest limits, UI control-plane hardening.
* `docs/SCHEMA_SPEC.md` — Canonical `capguard-lock.json` (`v1.0`), JSONL/SQLite `AuditEvent`, diff schema, FastAPI REST contracts.
* `docs/POLICY_RULES.md` — `LOW`/`MEDIUM`/`HIGH`/`CRITICAL` tiers, diff severity matrix, approval scoping, stdlib noise suppression.
* `docs/TEST_ATTACK_PLAN.md` — Benign demo app, `ATK-01`–`ATK-05`, `NEG-01`–`NEG-09`, CI matrix.
* `docs/IMPLEMENTATION_PLAN.md` — Ordered Phase 0–6 vertical slices, Done Criteria, granular commit plan.
* `docs/DESIGN.md` — Crisp 3-view localhost UI layout, tokens, and `CRITICAL` approval modal.

---

## 2. Tech Stack & Canonical Commands

* **Language & Runtime:** Python 3.11+ (`src/capguard/`), TypeScript + React + Tailwind (`src/capguard/ui/frontend/`).
* **Core Dependencies:** `typer`, `pydantic>=2`, `fastapi`, `uvicorn`, `pytest`, `ruff`.
* **Dev & Verification Commands:**
  ```bash
  pip install -e ".[dev]"               # Editable install
  ruff check src tests                  # Lint
  pytest tests/unit                     # Fast unit tests
  pytest tests/attacks                  # Benign + ATK-01..05 + NEG-01..09
  capguard doctor                       # Verify OS, arch, LSM, Landlock ABI
  ```

---

## 3. Non-Negotiable Engineering & Security Invariants

Violating ANY rule below is a release-blocking defect:

1. **Fail Closed Everywhere:** Missing/corrupt `capguard-lock.json` or unsupported schema major version MUST exit `1`. Unknown callers (`__unknown__`) in `--enforce` mode MUST block and log full stack context.
2. **Zero Silent Landlock Degradation:** Never wrap `landlock_create_ruleset`, `landlock_add_rule`, or `landlock_restrict_self` in a silent `best_effort` fallback. On Linux failure or unsupported OS with `--strict-os`, abort loudly with exit code **`3`**.
3. **Log Before Abort (PEP 551/578):** In `watchdog/`, ALWAYS flush the structured JSONL `AuditEvent` to the pre-opened `CAPGUARD_LOG_FD` *before* raising `PermissionError`.
4. **Never Log Secret Values:** Never write `.env` contents or `os.environ` values into `events.jsonl`, `stderr`, or API responses—only normalized file paths and env var *key names*.
5. **No Prefix Path-Check Bugs:** Always use `os.path.commonpath()` / resolved boundary checks—never `str.startswith("/app")` (which matches `/app2`).
6. **Lockfile & Logs Read-Only to Target Child:** Never grant Landlock write permission on `capguard-lock.json` or `.capguard/`; child writes logs strictly via inherited append-only FD.
7. **No Wildcard Approvals:** Both `capguard approve` and `POST /api/approve` MUST reject `*` / global grants and pin every approval to exact `name@version` + action + target.
8. **Hardened Loopback UI Only:** `ui/` MUST bind strictly to `127.0.0.1` (never `0.0.0.0`), validate `Host` and `Origin`, and verify `X-CapGuard-Token` via `hmac.compare_digest` on every mutating endpoint.
9. **Honest Security Wording:** Never claim Python `sys.addaudithook()` is an unbreakable sandbox, never claim Landlock isolates individual Python modules (it enforces a process-wide ceiling), and never assume Landlock UDP scoping below ABI v10.
10. **Granular Commits & Strict Scope:** Work one vertical slice at a time per `docs/IMPLEMENTATION_PLAN.md`. Run tests and `/diff` before committing logical units cleanly.
