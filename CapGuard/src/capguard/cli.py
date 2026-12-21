"""CapGuard CLI entrypoint."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer

from capguard.policy import (
    ApprovalAction,
    ApprovalError,
    ApprovalInfo,
    Capabilities,
    EnvReadCapability,
    Lockfile,
    NetworkCapability,
    PackageEntry,
    SchemaValidationError,
    SourceInfo,
    SubprocessCapability,
    approve_rule,
    compute_project_root_hash,
    diff_policies,
    format_diff_text,
    normalize_posix_path,
    parse_lockfile,
    serialize_diff_json,
    write_lockfile,
)
from capguard.sandbox.probe import probe_host
from capguard.scanner import DiscoveredPackage, scan_project

app = typer.Typer(
    name="capguard",
    help="CapGuard — 100% local-first dependency capability firewall.",
    no_args_is_help=True,
)


@app.callback()
def main() -> None:
    """CapGuard CLI."""


def _utc_now_ms() -> str:
    now = datetime.now(UTC)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def _build_lockfile(
    root: Path,
    discovered: dict[str, DiscoveredPackage],
) -> Lockfile:
    packages: dict[str, PackageEntry] = {}
    for pkg_id, pkg in discovered.items():
        raw = pkg.capabilities
        fs_read = sorted({normalize_posix_path(p) for p in raw.fs_read if p not in {"*", "/"}})
        fs_write = sorted({normalize_posix_path(p) for p in raw.fs_write if p not in {"*", "/"}})
        env_allow = sorted({k for k in raw.env_read_keys if k != "*"})
        net_hosts = (
            sorted({h for h in raw.network_hosts if h != "*"}) if raw.network_enabled else []
        )
        sub_exes = (
            sorted({e for e in raw.subprocess_executables if e != "*"})
            if raw.subprocess_enabled
            else []
        )

        packages[pkg_id] = PackageEntry(
            direct=pkg.direct,
            source=SourceInfo(
                registry=pkg.registry,
                resolved_url=pkg.resolved_url,
                integrity_hash=pkg.integrity_hash,
            ),
            install_scripts_detected=sorted(raw.install_scripts_detected),
            dynamic_code_flags=sorted(raw.dynamic_code_flags),
            capabilities=Capabilities(
                fs_read=fs_read,
                fs_write=fs_write,
                env_read=EnvReadCapability(allow=env_allow, deny_sensitive=True),
                network=NetworkCapability(enabled=raw.network_enabled, allow_hosts=net_hosts),
                subprocess=SubprocessCapability(
                    enabled=raw.subprocess_enabled,
                    allow_executables=sub_exes,
                ),
            ),
            approval=ApprovalInfo(
                status="auto-baseline",
                approved_at=None,
                approved_by_note=None,
                reason="Baseline capability scan",
            ),
        )

    return Lockfile(
        schema_version="1.0",
        generated_at_utc=_utc_now_ms(),
        ecosystem="python",
        project_root_hash=compute_project_root_hash(root),
        packages=packages,
    )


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
    lockfile = _build_lockfile(path.resolve(), discovered)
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
    new_lock = _build_lockfile(path.resolve(), discovered)
    report = diff_policies(old_lock, new_lock)

    if json_output:
        typer.echo(json.dumps(serialize_diff_json(report), indent=2))
    else:
        typer.echo(format_diff_text(report))

    if report.has_blocking_jumps:
        raise typer.Exit(code=2)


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
