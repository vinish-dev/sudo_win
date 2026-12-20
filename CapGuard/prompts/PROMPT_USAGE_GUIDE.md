# How to Build CapGuard Safely With Antigravity (`agy`)

Use one **fresh conversation** per phase (`prompts/00-...` through `prompts/06-...`) so context stays crisp and Antigravity strictly obeys `AGENTS.md` and `.agents/rules/`.

## Golden Workflow Loop (Repeat for Every Phase)

1. **Always start in `/plan` mode:** Paste the phase prompt and let Antigravity inspect `docs/` and generate its implementation plan artifact first. Check that it matches `docs/IMPLEMENTATION_PLAN.md` before approving edits.
2. **Keep terminal safety enabled:** Use `default` or sandboxed `auto` mode—do **not** run unrestricted auto-approve on your main laptop.
3. **Run tests inside WSL2 Ubuntu (for Linux Landlock):** Especially from Phase 0 (`capguard doctor`) and Phase 4 (`sandbox/`) onward, run inside WSL2 Ubuntu so real kernel Landlock syscalls execute and pass `ATK-05`.
4. **Run the Security Review Skill before committing:** After Phases 2, 3, 4, and 5, invoke the `review-security-boundary` skill (`.agents/skills/review-security-boundary/SKILL.md`) to hunt for silent fallbacks, prefix path bugs, or auth gaps.
5. **Inspect `/diff` & Commit Granularly:** Follow the suggested commits at the end of each phase in `docs/IMPLEMENTATION_PLAN.md` so every logical module can be reviewed or reverted cleanly.
6. **Be Your Own Red Team:** For every attack fixture (`ATK-01`–`ATK-05`), verify manually that the attack **actually succeeds without CapGuard** before celebrating that CapGuard blocks it.
