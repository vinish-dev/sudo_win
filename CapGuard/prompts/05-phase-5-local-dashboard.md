# Phase 5 Prompt — Hardened Localhost Dashboard (`ui/`)

*(Start a fresh Antigravity / `agy` session in `/plan` mode and paste below)*

---

Read `AGENTS.md`, `.agents/rules/dashboard-ui.md`, `docs/IMPLEMENTATION_PLAN.md` (Phase 5), `docs/DESIGN.md`, `docs/SCHEMA_SPEC.md` (Section 6), `docs/THREAT_MODEL.md` (Section 5), and `docs/TEST_ATTACK_PLAN.md` (`NEG-06`, `NEG-07`, `NEG-08`).

Execute **Phase 5 ONLY**:

1. Add `fastapi` and `uvicorn` to `pyproject.toml` core dependencies (and install into the project `.venv`, never the system environment), then build FastAPI local backend (`src/capguard/ui/server.py`, `security.py`, `routes.py`):
   - Hard-bind strictly to `127.0.0.1` (refuse `0.0.0.0`).
   - Generate random 256-bit `X-CapGuard-Token` per session; enforce constant-time validation (`401`) on `POST /api/approve`.
   - Enforce strict `Host` (`127.0.0.1:<port>` / `localhost:<port>`) and `Origin` validation (`403` on mismatch).
   - Implement `GET /api/status`, `GET /api/packages`, `GET /api/diffs`, `GET /api/alerts` (JSON polling + `Accept: text/event-stream` SSE), and atomic `POST /api/approve` (rejecting wildcards `400` and unconfirmed `CRITICAL` `400`).
2. Build minimalist React + Tailwind frontend (`src/capguard/ui/frontend/`) strictly following `docs/DESIGN.md`:
   - Compact `48px` header with live OS status pill (`Linux Landlock: Active (ABI vX)` vs. `App-Layer Only (Kernel Wall Unavailable)`).
   - Exact 3 views: `Packages`, `Permission Diffs`, `Live Alerts`.
   - Mandatory `CRITICAL` Approval Confirmation Modal with explicit version/action/target statement and checkbox.
   - Zero decorative charts, hero banners, or SaaS fluff.
3. Wire `capguard ui [--port 7700]` in `src/capguard/cli.py`.
4. Add `tests/unit/test_ui_security.py` covering `NEG-06`, `NEG-07`, `NEG-08`, and SSE streaming.

Run `pytest -v`, verify the live UI via `/browser` against `docs/DESIGN.md`, and run `review-security-boundary` before stopping for my review.
