---
trigger: glob
globs:
  - "src/capguard/ui/**"
  - "ui/**"
---

# Localhost Dashboard Rules (`ui/**`)

When building or editing the FastAPI backend or React frontend:

1. **Follow `docs/DESIGN.md` Strictly:** Implement ONLY the 3 specified views (`Packages`, `Permission Diffs`, `Live Alerts`), the compact `48px` top bar, and the live OS kernel status pill (`Linux Landlock: Active (ABI vX)` vs. `App-Layer Only (Kernel Wall Unavailable)`).
2. **Zero Decorative Bloat:** No marketing hero banners, no pie/donut charts, no glassmorphism, no neon glows, no rounded SaaS cards. Use clean monospace (`tabular-nums`) for package IDs, timestamps, paths, and status tags.
3. **Loopback & Control-Plane Hardening:**
   * Bind strictly to `127.0.0.1` (refuse `0.0.0.0`).
   * Enforce `Host` (`127.0.0.1:<port>` / `localhost:<port>`) and `Origin` checks (HTTP `403` on mismatch).
   * Require `X-CapGuard-Token` checked via `hmac.compare_digest` on `POST /api/approve` (HTTP `401` on failure).
4. **`CRITICAL` Confirmation Modal:** Never allow one-click direct approval of `CRITICAL` targets without the explicit confirmation modal displaying exact `package@version`, `action`, `target`, and checkbox consent (`confirm_critical: true`).
5. **API Schema Parity:** Match every payload and error code (`ERR_INVALID_TOKEN`, `ERR_INVALID_ORIGIN_OR_HOST`, `ERR_WILDCARD_FORBIDDEN`, `ERR_CRITICAL_CONFIRM_REQUIRED`, `ERR_LOCKFILE_CONFLICT`) defined in `docs/SCHEMA_SPEC.md`.
