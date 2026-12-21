"""CapGuard CLI entrypoint."""

from __future__ import annotations

import typer

from capguard.sandbox.probe import probe_host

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
