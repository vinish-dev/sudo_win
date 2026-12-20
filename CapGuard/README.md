# CapGuard — Per-Dependency Capability Firewall

> **Least-privilege permissions for your third-party `pip` (and future `npm`) packages—100% local, fail-closed, zero cloud telemetry.**

CapGuard scans your dependencies into a deterministic permission lockfile (`capguard-lock.json`), pauses unsafe updates and malicious install scripts before they execute, attributes and soft-blocks unauthorized runtime calls inside your app (`sys.addaudithook`), enforces a hard process-wide **Linux Landlock** kernel ceiling on Linux/WSL2, and gives you a minimalist `127.0.0.1` dashboard to review diffs and live alerts.

---

## Repository Layout

```text
capguard/
├── AGENTS.md                        # Master instructions & invariants for Antigravity / agy
├── docs/                            # Complete engineering specifications
│   ├── PRD.md                       # Product requirements, workflows, MVP cuts
│   ├── ARCHITECTURE.md              # Module boundaries, execution flow, attribution, ABI matrix
│   ├── THREAT_MODEL.md              # Trust boundaries, 5 attacks, honest PEP 578 / Landlock limits
│   ├── SCHEMA_SPEC.md               # Canonical lockfile, JSONL/SQLite, diff & REST API contracts
│   ├── POLICY_RULES.md              # Sensitivity tiers, jump severity, approval scoping, noise filter
│   ├── TEST_ATTACK_PLAN.md          # Benign app, ATK-01..05, NEG-01..09, cross-platform CI matrix
│   ├── IMPLEMENTATION_PLAN.md       # Ordered Phase 0–6 vertical slices & stop gates
│   └── DESIGN.md                    # Minimalist 3-view localhost UI specification
├── .agents/
│   ├── rules/                       # Modular Antigravity rules (with YAML trigger frontmatter)
│   └── skills/                      # Repeatable security-review & attack-suite skills
├── prompts/                         # Copy-paste Antigravity / agy prompts for Phases 0–6
├── src/capguard/                    # Python package modules (built phase by phase)
├── tests/                           # Unit tests, adversarial attacks & fixtures
└── demo/                            # 90-second live stage demo harness
```

---

## Quickstart With Antigravity (`agy`)

1. Unzip this workspace and initialize Git:
   ```bash
   cd capguard
   git init
   git add .
   git commit -m "docs: initialize CapGuard specs, Antigravity rules, skills, and phase prompts"
   ```
2. Open `prompts/PROMPT_USAGE_GUIDE.md` for workflow guardrails (`/plan`, `/diff`, `/browser`, fresh chat per phase).
3. Start with `prompts/00-kickoff-and-phase-0.md` inside Antigravity / `agy` (in WSL2 Ubuntu on Windows 11 so Landlock tests run natively).

---

## OS Support & Honest Security Boundaries

| Feature | Linux & WSL2 | Native Windows | macOS |
| :--- | :---: | :---: | :---: |
| Static AST scanner & `capguard-lock.json` | Yes | Yes | Yes |
| Safe staged install (`capguard install`) & `diff` | Yes | Yes | Yes |
| App-level watchdog attribution & soft-blocking | Yes | Yes | Yes |
| Local `127.0.0.1` dashboard & live alerts | Yes | Yes | Yes |
| **Linux Landlock kernel wall (fail-closed ceiling)** | **Yes** | No (use WSL2/Docker) | No |

* **App-level hooks (`sys.addaudithook`)** provide package attribution and soft-blocking inside the shared process; per PEP 578/551 they are *not* an unbreakable sandbox on their own.
* **Linux Landlock** enforces a real OS-level **process-wide** ceiling (catching native `ctypes` bypasses outside approved ceilings), while the watchdog enforces per-package isolation inside it.
* **Static AST scanning** is a best-effort baseline estimate paired with `--learn` observation and runtime enforcement.
