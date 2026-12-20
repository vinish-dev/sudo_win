---
trigger: glob
globs:
  - "src/capguard/sandbox/**"
  - "sandbox/**"
  - "tests/attacks/test_landlock*"
---

# Linux Landlock Sandbox Rules (`sandbox/**`)

When writing or modifying kernel sandbox code:

1. **Strict Execution Ordering:** Always call `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` -> `landlock_create_ruleset()` -> `landlock_add_rule()` -> `landlock_restrict_self()` **before** importing or executing untrusted target code.
2. **Runtime ABI Probing:** Always query `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` at runtime. Mask ruleset access flags strictly to the probed ABI (v1 FS, v2 REFER, v3 TRUNCATE, v4 TCP bind/connect, v5 IOCTL_DEV, v6 UNIX/signals, v7 audit). NEVER assume UDP filtering below ABI v10.
3. **Architecture-Safe Syscall Numbers:** Verify syscall numbers work on both `x86_64` and `aarch64` (`SYS_landlock_create_ruleset = 444`, `SYS_landlock_add_rule = 445`, `SYS_landlock_restrict_self = 446` on modern Linux `x86_64` and `arm64`).
4. **Zero Silent `best_effort` Fallbacks:** If a required Landlock syscall fails unexpectedly on Linux/WSL2, abort immediately with exit code `3` and print the exact `errno` and failing path/rule.
5. **Protect CapGuard Files:** Never grant Landlock write access to `capguard-lock.json` or `.capguard/`. Child processes log solely through their pre-opened append-only `CAPGUARD_LOG_FD`.
6. **Mandatory Verification:** Test changes inside Linux/WSL2 against `ATK-05` (`ctypes` libc `open()` bypass) and `NEG-03` (`--strict-os` failure exit `3`).
