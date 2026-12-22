"""CapGuard CLI entrypoint."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Annotated

import typer

from capguard.installer.staging import (
    InstallError,
    InstallPlan,
    SandboxTestError,
    promote_staged,
    sandbox_test_wheel,
    stage_and_check,
)
from capguard.policy import (
    ApprovalAction,
    ApprovalError,
    SchemaValidationError,
    approve_rule,
    classify_dynamic_flag,
    diff_policies,
    format_diff_text,
    parse_lockfile,
    serialize_diff_json,
    write_lockfile,
)
from capguard.sandbox.probe import probe_host
from capguard.scan_lock import build_lockfile
from capguard.scanner import scan_project
from capguard.store.jsonl_store import open_log_fd
from capguard.ui.server import run_server
from capguard.watchdog.hook import RunMode

app = typer.Typer(
    name="capguard",
    help="CapGuard — 100% local-first dependency capability firewall.",
    no_args_is_help=True,
)


@app.callback()
def main() -> None:
    """CapGuard CLI."""


@app.command()
def doctor() -> None:
    """Inspect host OS, architecture, Python runtime, active LSMs, and Landlock ABI."""
    info = probe_host()
    lsm_display = ", ".join(info.lsm_list) if info.lsm_list else "unavailable"
    landlock_display = (
        f"active (ABI v{info.landlock_abi})"
        if info.landlock_available and info.landlock_abi is not None
        else info.landlock_reason
    )

    typer.echo(f"OS:           {info.os_name} {info.os_release}")
    typer.echo(f"Architecture: {info.arch}")
    typer.echo(f"Python:       {info.python_version}")
    typer.echo(f"LSMs:         {lsm_display}")
    typer.echo(f"Landlock:     {landlock_display}")


@app.command()
def scan(
    path: Annotated[Path, typer.Option("--path", help="Project root directory.")] = Path("."),
    output: Annotated[
        Path, typer.Option("--output", help="Path to write capguard-lock.json.")
    ] = Path("capguard-lock.json"),
    site_packages: Annotated[
        Path | None, typer.Option("--site-packages", help="Optional site-packages path.")
    ] = None,
) -> None:
    """Statically scan installed dependencies and write deterministic capguard-lock.json."""
    discovered = scan_project(path.resolve(), site_packages=site_packages)
    lockfile = build_lockfile(path.resolve(), discovered)
    changed = write_lockfile(lockfile, output)
    status = "wrote" if changed else "unchanged"
    typer.echo(f"capguard scan: {status} {output} ({len(lockfile.packages)} packages)")


@app.command()
def diff(
    lock: Annotated[
        Path, typer.Option("--lock", help="Existing capguard-lock.json path.")
    ] = Path("capguard-lock.json"),
    path: Annotated[Path, typer.Option("--path", help="Project root directory.")] = Path("."),
    json_output: Annotated[
        bool, typer.Option("--json", help="Emit machine-readable DiffReport JSON.")
    ] = False,
    site_packages: Annotated[
        Path | None, typer.Option("--site-packages", help="Optional site-packages path.")
    ] = None,
) -> None:
    """Compare current dependencies against capguard-lock.json and exit 2 on blocking jumps."""
    if not lock.exists():
        typer.echo(f"capguard diff: lockfile not found: {lock}", err=True)
        raise typer.Exit(code=1)

    try:
        old_lock = parse_lockfile(lock.read_text(encoding="utf-8"))
    except SchemaValidationError as exc:
        typer.echo(f"capguard diff: invalid lockfile: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    discovered = scan_project(path.resolve(), site_packages=site_packages)
    new_lock = build_lockfile(path.resolve(), discovered)
    report = diff_policies(old_lock, new_lock)

    if json_output:
        typer.echo(json.dumps(serialize_diff_json(report), indent=2))
    else:
        typer.echo(format_diff_text(report))

    if report.has_blocking_jumps:
        raise typer.Exit(code=2)


@app.command()
def install(
    pkg_spec: Annotated[str, typer.Argument(help="Local archive, PyPI name or name==version.")],
    lock: Annotated[Path, typer.Option("--lock")] = Path("capguard-lock.json"),
    index_url: Annotated[
        str | None,
        typer.Option("--index-url", help="Optional PyPI-compatible index (TestPyPI/loopback)."),
    ] = None,
    sandbox_test: Annotated[
        bool,
        typer.Option(
            "--sandbox-test",
            help="Test-import wheel in an isolated sandbox before allowing pip install.",
        ),
    ] = False,
) -> None:
    """Inspect a package and install only a clean or explicitly reviewed wheel."""
    try:
        with stage_and_check(pkg_spec, lock, index_url=index_url) as plan:
            typer.echo(f"Staged {plan.package_id} sha256-{plan.digest}")
            typer.echo(f"install_scripts_detected: {json.dumps(plan.scripts)}")
            typer.echo(format_diff_text(plan.report))
            if plan.archive.suffix != ".whl":
                typer.echo("Source distribution inspected only. No installation performed.")
                if plan.needs_review:
                    raise typer.Exit(2)
                return
            approved = plan.needs_review and _confirm_install(plan)
            if plan.needs_review and not approved:
                typer.echo("Installation paused: unapproved permissions.", err=True)
                raise typer.Exit(2)
            if sandbox_test:
                typer.echo(f"Running isolated sandbox test for {plan.package_id}...")
                sandbox_test_wheel(plan)
                typer.echo(f"Sandbox test passed for {plan.package_id}.")
            code = promote_staged(plan, approved=approved)
            if code == 2:
                typer.echo("Installation paused: unapproved permissions.", err=True)
            if code:
                raise typer.Exit(code)
            typer.echo(f"Installed {plan.package_id} without dependencies.")
    except typer.Exit:
        raise
    except SandboxTestError as exc:
        typer.echo(f"capguard install: {exc}", err=True)
        raise typer.Exit(2) from exc
    except InstallError as exc:
        typer.echo(f"capguard install: {exc}", err=True)
        raise typer.Exit(1) from exc
    except (OSError, ValueError, SyntaxError, RuntimeError, EOFError, KeyError,
            tarfile.TarError, zipfile.BadZipFile) as exc:
        typer.echo("capguard install: cannot validate lockfile or package archive.", err=True)
        raise typer.Exit(1) from exc


def _confirm_install(plan: InstallPlan) -> bool:
    """One-shot approval per scoped finding, without altering runtime policy."""
    if not sys.stdin.isatty() or os.environ.get("CI"):
        return False
    findings = {("install_script", script, "CRITICAL") for script in plan.scripts}
    for change in plan.report.changes:
        if not change.requires_approval:
            continue
        for delta in change.newly_requested_capabilities:
            for target in delta.added_values:
                findings.add((delta.action, target, delta.severity))
        for flag in change.new_dynamic_code_flags:
            findings.add(("dynamic_code", flag, classify_dynamic_flag(flag)))
    for action, target, severity in sorted(findings):
        if target.strip().lower() in {"", "/", "\\", "all", "0.0.0.0"} or "*" in target:
            return False
        label = f"{severity} {plan.package_id} {action} {target!r}"
        try:
            prompt = f"Approve {label} for this wheel installation only?"
            if not typer.confirm(prompt, default=False):
                return False
        except typer.Abort:
            return False
    return bool(findings)


@app.command()
def approve(
    package_id: Annotated[str, typer.Argument(help="Exact package@version identifier.")],
    fs_read: Annotated[
        str | None, typer.Option("--fs-read", help="Allow scoped read path.")
    ] = None,
    fs_write: Annotated[
        str | None, typer.Option("--fs-write", help="Allow scoped write path.")
    ] = None,
    env: Annotated[str | None, typer.Option("--env", help="Allow scoped env var key.")] = None,
    net: Annotated[str | None, typer.Option("--net", help="Allow scoped host[:port].")] = None,
    executable: Annotated[
        str | None, typer.Option("--exec", help="Allow scoped executable.")
    ] = None,
    reason: Annotated[
        str, typer.Option("--reason", help="Justification recorded in lockfile.")
    ] = "Approved via CLI",
    confirm_critical: Annotated[
        bool,
        typer.Option("--confirm-critical", help="Required when approving CRITICAL targets."),
    ] = False,
    lock: Annotated[
        Path, typer.Option("--lock", help="Path to capguard-lock.json.")
    ] = Path("capguard-lock.json"),
) -> None:
    """Grant a single scoped capability approval to an exact package@version."""
    selections: list[tuple[ApprovalAction, str]] = []
    if fs_read is not None:
        selections.append(("fs_read", fs_read))
    if fs_write is not None:
        selections.append(("fs_write", fs_write))
    if env is not None:
        selections.append(("env_read", env))
    if net is not None:
        selections.append(("network", net))
    if executable is not None:
        selections.append(("subprocess", executable))

    if len(selections) != 1:
        typer.echo(
            "capguard approve: specify exactly one of --fs-read, --fs-write, --env, --net, --exec",
            err=True,
        )
        raise typer.Exit(code=1)

    action, target = selections[0]
    try:
        _entry, symlink_warning = approve_rule(
            lock,
            package_id,
            action,
            target,
            reason=reason,
            confirm_critical=confirm_critical,
        )
    except ApprovalError as exc:
        typer.echo(f"capguard approve: error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if symlink_warning:
        typer.echo(f"capguard approve: warning: {symlink_warning}", err=True)
    typer.echo(f"capguard approve: granted {action}({target}) for {package_id}")


@app.command(context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def run(
    ctx: typer.Context,
    learn: Annotated[bool, typer.Option("--learn", help="Discovery mode (allow + log).")] = False,
    warn: Annotated[bool, typer.Option("--warn", help="Warn mode (allow + warn).")] = False,
    enforce: Annotated[
        bool, typer.Option("--enforce", help="Enforce mode (block + log, default).")
    ] = False,
    strict_os: Annotated[
        bool, typer.Option("--strict-os", help="Abort with exit 3 if Linux Landlock unavailable.")
    ] = False,
    lock: Annotated[
        Path, typer.Option("--lock", help="Path to capguard-lock.json.")
    ] = Path("capguard-lock.json"),
    log: Annotated[
        Path, typer.Option("--log", help="Path to append-only JSONL event log.")
    ] = Path(".capguard/events.jsonl"),
    workspace: Annotated[
        Path, typer.Option("--path", help="Workspace root directory.")
    ] = Path("."),
) -> None:
    """Run a target command under CapGuard watchdog (and Landlock on Linux)."""
    selected = [m for flag, m in ((learn, "learn"), (warn, "warn"), (enforce, "enforce")) if flag]
    if len(selected) > 1:
        typer.echo("capguard run: specify at most one of --learn, --warn, --enforce", err=True)
        raise typer.Exit(code=1)
    mode: RunMode = selected[0] if selected else "enforce"  # type: ignore[assignment]

    cmd = list(ctx.args)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        typer.echo("capguard run: missing target command after '--'", err=True)
        raise typer.Exit(code=1)

    lock_resolved = lock.resolve()
    if not lock_resolved.is_file():
        typer.echo(f"capguard run: lockfile not found: {lock_resolved}", err=True)
        raise typer.Exit(code=1)
    try:
        parse_lockfile(lock_resolved.read_text(encoding="utf-8"))
    except SchemaValidationError as exc:
        typer.echo(f"capguard run: invalid lockfile {lock_resolved}: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    host = probe_host()
    if not host.landlock_available:
        if strict_os:
            typer.echo(
                f"capguard run: --strict-os aborted; Linux Landlock unavailable "
                f"({host.os_name}: {host.landlock_reason})",
                err=True,
            )
            raise typer.Exit(code=3)
        typer.echo(
            f"WARNING: Linux kernel wall unavailable on {host.os_name} "
            f"({host.landlock_reason}). Running app-level attribution/blocking ONLY.",
            err=True,
        )
    else:
        typer.echo(
            f"capguard: Linux Landlock active (ABI v{host.landlock_abi})",
            err=True,
        )

    log_path_resolved = log.resolve()
    log_fd = open_log_fd(log_path_resolved)
    preload_dir = Path(__file__).resolve().parent / "watchdog" / "_preload"
    src_dir = Path(__file__).resolve().parent.parent

    child_env = os.environ.copy()
    existing_pp = child_env.get("PYTHONPATH", "")
    pp_parts = [str(preload_dir), str(src_dir)]
    if existing_pp:
        pp_parts.append(existing_pp)
    child_env["PYTHONPATH"] = os.pathsep.join(pp_parts)
    child_env["CAPGUARD_LOCKFILE"] = str(lock_resolved)
    child_env["CAPGUARD_MODE"] = mode
    child_env["CAPGUARD_WORKSPACE_ROOT"] = str(workspace.resolve())
    child_env["CAPGUARD_LOG_FD"] = str(log_fd)
    child_env["CAPGUARD_LOG_PATH"] = str(log_path_resolved)
    child_env["CAPGUARD_STRICT_OS"] = "1" if strict_os else "0"

    # Resolve 'python' to current interpreter so .venv packages/hooks are preserved
    if cmd[0] in {"python", "python3"}:
        cmd[0] = sys.executable

    popen_kwargs: dict[str, object] = {"env": child_env}
    if os.name == "nt":
        popen_kwargs["close_fds"] = False
    else:
        popen_kwargs["pass_fds"] = (log_fd,)

    try:
        proc = subprocess.run(cmd, **popen_kwargs)  # type: ignore[arg-type]
    finally:
        try:
            os.close(log_fd)
        except OSError:
            pass

    raise typer.Exit(code=proc.returncode)


@app.command()
def ui(
    port: Annotated[int, typer.Option("--port", help="Loopback port (127.0.0.1 only).")] = 7700,
    host: Annotated[
        str, typer.Option("--host", help="Bind address (must remain 127.0.0.1).")
    ] = "127.0.0.1",
    path: Annotated[Path, typer.Option("--path", help="Project root directory.")] = Path("."),
    lock: Annotated[
        Path, typer.Option("--lock", help="Path to capguard-lock.json.")
    ] = Path("capguard-lock.json"),
    log: Annotated[
        Path, typer.Option("--log", help="Path to append-only JSONL event log.")
    ] = Path(".capguard/events.jsonl"),
) -> None:
    """Start the hardened 127.0.0.1 local dashboard and print the one-time token URL."""
    if host != "127.0.0.1":
        typer.echo("capguard ui: binding to non-loopback address is forbidden", err=True)
        raise typer.Exit(code=1)
    run_server(
        host=host,
        port=port,
        workspace_root=path.resolve(),
        lock_path=lock.resolve(),
        log_path=log.resolve(),
    )


if __name__ == "__main__":
    app()
