"""The public CLI speaks only to the forwarded controller. No local fallback."""

import argparse
import http.client
import json
import os
import subprocess
import sys
from contextlib import closing

from capguard.remote import management
from capguard.remote.protocol import Event, Report, Request

FINDING_NAMES = {
    "dynamic_code": "dynamic code execution",
    "env_read": "reading environment variables",
    "fs_read": "reading files",
    "fs_write": "writing files",
    "network_connect": "network access",
    "subprocess_exec": "starting another program",
    "install_script": "running installation scripts",
    "native_load": "loading native libraries",
    "canary_read": "reading a simulated secret file",
}


def verdict_meaning(report: Report) -> str:
    if report.verdict == "PASSED":
        return "The checks performed found nothing that requires review."
    if report.verdict == "INCONCLUSIVE":
        return "The sandbox could not complete the import test. Some behavior remains untested."
    if report.verdict == "BLOCKED":
        if len(report.observed) == 1:
            return f"The sandbox blocked {FINDING_NAMES[report.observed[0]]} during import."
        return "The sandbox stopped a prohibited operation during the import test."
    findings = dict.fromkeys(report.changes + report.observed)
    if len(findings) == 1:
        action = FINDING_NAMES[next(iter(findings))]
        return f"Check whether {action} is expected for this package."
    return "Review the listed capabilities and activity before trusting this package."


def arguments():
    parser = argparse.ArgumentParser(
        prog="capguard", description="Inspect packages using a local or SSH-forwarded controller."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    server = sub.add_parser("server", help="Start, check or stop the local controller")
    actions = server.add_subparsers(dest="action", required=True)
    start = actions.add_parser("start", help="Run visibly until Ctrl+C or server stop")
    start.add_argument("--background", action="store_true", help="Detach and log to controller.log")
    actions.add_parser("status", help="Show the controller PID and idle workers")
    actions.add_parser("stop", help="Shut down the local managed controller")
    for name, help_text in {
        "inspect": "Analyze a remote wheel (default: install and import)",
        "scan": "Static capabilities only",
        "diff": "Static changes against the remote lockfile",
        "install": "Install and import in a disposable remote worker only",
        "run": "Run the remote import probe, never a local command",
        "ui": "Show recent reports in the terminal",
        "doctor": "Test remote worker availability",
        "approve": "Grant an exact capability in the remote policy",
    }.items():
        cmd = sub.add_parser(name, help=help_text)
        if name not in ("doctor", "ui"):
            cmd.add_argument("package", help="name or name==version")
        if name == "approve":
            cmd.add_argument(
                "action", choices=("env_read", "fs_read", "fs_write", "network", "subprocess")
            )
            cmd.add_argument("target")
            cmd.add_argument("--confirm-critical", action="store_true")
        elif name not in ("doctor", "ui"):
            cmd.add_argument("--fresh", action="store_true", help="Bypass both caches")
            if name in ("inspect", "install", "run"):
                group = cmd.add_mutually_exclusive_group()
                group.add_argument("--deep", dest="mode", action="store_const", const="deep")
                if name == "inspect":
                    group.add_argument("--quick", dest="mode", action="store_const", const="quick")
                cmd.set_defaults(mode="standard")
        cmd.add_argument("--json", action="store_true", help="Print structured result")
    options = parser.parse_args()
    if options.command == "server":
        return options
    args = vars(options)
    raw = args.pop("json")
    try:
        return Request(**args), raw
    except ValueError:
        parser.error("Expected a PyPI name or exact version and valid scoped options")


def receive(response):
    if (
        response.status != 200
        or response.getheader("Content-Type", "").split(";")[0] != "text/event-stream"
    ):
        raise ValueError("Invalid server response")
    for _ in range(24):
        frame = response.readline(16385)
        if not frame.startswith(b"data: ") or len(frame) > 16384 or response.readline(2) != b"\n":
            raise ValueError("Invalid stream")
        event = Event.model_validate_json(frame[6:])
        if event.stage == "failed" and event.verdict:
            return event
        if event.stage in ("failed", "busy"):
            raise RuntimeError("Inspection failed")
        if event.stage == "complete":
            return event
        print(f"[{event.elapsed_ms / 1000:.2f}s] {event.stage}", file=sys.stderr, flush=True)
    raise ValueError("Missing result")


def result(job, event, raw):
    report = event.report
    if event.verdict:
        message = f"VERDICT: {event.verdict}\nThe inspection failed before a report was available."
    elif job.command == "doctor":
        if event.ready is None:
            raise ValueError
        message = f"Remote worker healthy. Idle workers: {event.ready}"
    elif job.command == "approve":
        if not event.approved:
            raise ValueError
        message = "Remote policy updated."
    elif job.command == "ui":
        if event.history is None:
            raise ValueError
        message = (
            "\n".join(
                f"{r.package:<35} {r.mode:<10} {r.severity:<10} {r.outcome:<12} "
                f"{r.verdict.replace('_', ' ')}"
                for r in event.history
            )
            or "No recent reports."
        )
    else:
        if (
            not report
            or report.mode != job.mode
            or report.package.split("==")[0] != job.package.split("==")[0]
        ):
            raise ValueError
        if "==" in job.package:
            from packaging.version import Version

            if Version(report.package.split("==")[1]) != Version(job.package.split("==")[1]):
                raise ValueError
        message = "\n".join(
            [
                f"{report.package} ({report.mode}) | SHA256 {report.digest}",
                "Static capabilities: " + (", ".join(report.findings) or "none detected"),
                "Policy changes: " + (", ".join(report.changes) or "none detected"),
                f"Static change severity: {report.severity}",
                f"Remote test: {report.outcome} ({report.imports} completed imports)",
                "Runtime observations: " + (", ".join(report.observed) or "none recorded"),
                "No local installation. Limited coverage does not establish safety.",
                "",
                f"VERDICT: {report.verdict.replace('_', ' ')}"
                + (" (static checks only)" if report.mode == "quick" else ""),
                verdict_meaning(report),
            ]
        )
    print(json.dumps(event.model_dump(exclude_none=True)) if raw else message)
    if event.verdict or (report and report.verdict == "INCONCLUSIVE"):
        return 1
    if report and report.verdict in ("REVIEW_REQUIRED", "BLOCKED"):
        return 2
    return 0


def main():
    options = arguments()
    if isinstance(options, argparse.Namespace):
        return management.manage(options.action, background=getattr(options, "background", False))
    job, raw = options
    try:
        token = management.token()
        with closing(http.client.HTTPConnection("127.0.0.1", 7790, timeout=85)) as conn:
            if "CAPGUARD_TOKEN" not in os.environ:
                management.verify(conn, token)
            conn.request(
                "POST",
                "/v1/jobs",
                body=job.model_dump_json().encode(),
                headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
            )
            return result(job, receive(conn.getresponse()), raw)
    except ConnectionRefusedError:
        print(
            "Controller unavailable. Run 'capguard server start' or connect your SSH tunnel.",
            file=sys.stderr,
        )
        return 1
    except (
        OSError,
        ValueError,
        RuntimeError,
        http.client.HTTPException,
        subprocess.TimeoutExpired,
    ):
        print(
            "Remote request failed or incomplete. Check the tunnel, credentials, "
            "policy and worker. No local fallback.",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
