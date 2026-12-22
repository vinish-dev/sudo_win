"""One-shot Linux container entrypoint. Only the registry worker has egress."""

import hashlib
import http.client
import json
import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from packaging.specifiers import SpecifierSet
from packaging.tags import sys_tags
from packaging.utils import parse_wheel_filename
from packaging.version import Version

from capguard.installer.staging import stage_and_check
from capguard.remote.protocol import Request, Runtime, Static

LIMIT = 32 * 1024 * 1024


def read_exact(stream, length):
    data = stream.read(length)
    if len(data) != length:
        raise ValueError("Truncated input")
    return data


def get(host, path, limit):
    conn = http.client.HTTPSConnection(host, timeout=12)
    try:
        conn.request("GET", path, headers={"User-Agent": "CapGuard/0.1"})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("Registry unavailable")
        data = response.read(limit + 1)
        if len(data) > limit:
            raise ValueError("Size exceeded")
        return data
    finally:
        conn.close()


def registry(stream):
    spec = Request.model_validate_json(stream.readline(4096)).package
    name, _, version = spec.partition("==")
    path = f"/pypi/{name}" + (f"/{version}" if version else "") + "/json"
    release = json.loads(get("pypi.org", path, 8 * 1024 * 1024))
    tags = {tag: i for i, tag in enumerate(sys_tags())}
    choices = []
    for item in release["urls"]:
        filename = item["filename"]
        if item["yanked"] or not filename.endswith(".whl") or item["size"] > LIMIT:
            continue
        if not SpecifierSet(item.get("requires_python") or "").contains(
            ".".join(map(str, sys.version_info[:3]))
        ):
            continue
        dist, ver, _, wheel_tags = parse_wheel_filename(filename)
        if (
            dist != name
            or ver != Version(release["info"]["version"])
            or (version and ver != Version(version))
        ):
            continue
        if compatible := wheel_tags & tags.keys():
            choices.append((min(tags[tag] for tag in compatible), filename, item))
    _, filename, item = min(choices, key=lambda x: x[:2])
    url = urlsplit(item["url"])
    if (
        url.scheme != "https"
        or url.netloc != "files.pythonhosted.org"
        or not url.path.startswith("/packages/")
    ):
        raise ValueError("Unexpected registry")
    digest = item["digests"]["sha256"]
    print(json.dumps(dict(filename=filename, digest=digest, size=item["size"])), flush=True)
    if stream.readline(16) == b"fetch\n":
        data = get(url.netloc, url.path, LIMIT)
        if len(data) != item["size"] or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("Integrity failure")
        sys.stdout.buffer.write(data)


def static_report(plan):
    changes = {d.action for c in plan.report.changes for d in c.newly_requested_capabilities}
    if any(c.new_dynamic_code_flags for c in plan.report.changes):
        changes.add("dynamic_code")
    if plan.scripts:
        changes.add("install_script")
    return Static(
        findings=sorted(plan.findings),
        changes=sorted(changes),
        severity=plan.report.max_severity,
        review=plan.needs_review,
    )


def install(archive):
    subprocess.run(
        [
            sys.executable,
            "-I",
            "-m",
            "pip",
            "--isolated",
            "install",
            "--no-index",
            "--no-deps",
            "--no-cache-dir",
            "--no-compile",
            "--only-binary=:all:",
            "--disable-pip-version-check",
            "--target",
            "/tmp/site",
            str(archive),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=20,
        check=True,
    )


def probe(mode):
    site = Path("/tmp/site")
    modules = set()
    for entry in site.iterdir():
        name = entry.stem if entry.suffix == ".py" else entry.name
        if (
            name.isidentifier()
            and not name.startswith("__")
            and (entry.is_dir() or entry.suffix == ".py")
        ):
            modules.add(name)
    result = Runtime(observed=[], imports=0, outcome="incomplete")
    if not modules or len(modules) > 16 or list(site.glob("*.pth")):
        return result
    Path(".env").write_text("SECRET_KEY=synthetic\n")
    for module in sorted(modules):
        # A child gets no control channel or package manager credentials.
        for scenario in ["import", "reload"] if mode == "deep" else ["import"]:
            with tempfile.TemporaryFile() as events:
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-m",
                        "capguard.remote.observe",
                        module,
                        scenario,
                        str(events.fileno()),
                    ],
                    env={
                        "SECRET_KEY": "synthetic",
                        "HOME": "/tmp",
                        "PATH": "/usr/local/bin:/usr/bin:/bin",
                    },
                    pass_fds=(events.fileno(),),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=8,
                )
                events.seek(0)
                records = events.read(1025)
            if len(records) > 1024:
                raise ValueError("Oversized telemetry")
            lines = records.decode("ascii").splitlines()
            finished = bool(lines and lines[-1] == "finished")
            if finished:
                lines.pop()
            result.observed = sorted(set(result.observed + lines))
            if proc.returncode == 23 and lines:
                result.outcome = "blocked"
                return result
            if proc.returncode or not finished:
                return result
            result.imports += 1
    result.outcome = "imported"
    return result


def offline(stream):
    header = json.loads(stream.readline(2048))
    if os.getuid() == 0 or set(os.listdir("/sys/class/net")) - {"lo"}:
        raise RuntimeError("Invalid isolation")
    if header == {"doctor": True}:
        print("healthy", flush=True)
        return
    lock = Path("/tmp/policy.json")
    lock.write_bytes(read_exact(stream, header["policy_size"]))
    archive = Path("/tmp") / header["filename"]
    archive.write_bytes(read_exact(stream, header["size"]))
    with stage_and_check(str(archive), lock, parallel=True) as plan:
        lock.unlink()
        archive.unlink()
        if plan.digest != header["digest"] or plan.package_id != header["package"]:
            raise ValueError("Wrong artifact")
        print(static_report(plan).model_dump_json(), flush=True)
        mode = header["mode"]
        if mode == "quick":
            return
        print("installing", flush=True)
        install(plan.archive)
    print("importing", flush=True)
    print(probe(mode).model_dump_json(), flush=True)


def main():
    os.chdir("/tmp")
    signal.alarm(120)
    print("ready", flush=True)
    if sys.argv[1] == "registry":
        registry(sys.stdin.buffer)
    elif sys.argv[1] == "offline":
        offline(sys.stdin.buffer)
    else:
        raise ValueError("Unknown job")


if __name__ == "__main__":
    main()
