"""Synthetic wheels only. No registry, local pip install or real credentials."""

import asyncio
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient

from capguard.remote import client, management, service
from capguard.remote.containers import Pool, options
from capguard.remote.engine import Engine
from capguard.remote.protocol import Event, Request

LOCK = Path(__file__).parents[1] / "fixtures/demo_app/capguard-lock.json"
FILENAME = "sample-1.0-py3-none-any.whl"


def wheel(code):
    output = io.BytesIO()
    with ZipFile(output, "w") as z:
        z.writestr("sample/__init__.py", code)
        info = "sample-1.0.dist-info/"
        z.writestr(info + "METADATA", "Metadata-Version: 2.1\nName: sample\nVersion: 1.0\n\n")
        z.writestr(info + "WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        z.writestr(
            info + "RECORD", "".join(f"{name},,\n" for name in z.namelist() + [info + "RECORD"])
        )
    return output.getvalue()


class MockBox:
    def __init__(self, lines, body):
        self.lines = iter(lines)
        self.body = body
        self.proc = SimpleNamespace(stdout=self)

    async def send(self, *args):
        pass

    async def line(self):
        return next(self.lines)

    async def readexactly(self, n):
        return self.body


class FixturePool(Pool):
    def __init__(self, code="value = 1\n", real=False):
        super().__init__("capguard-phase7-dev", size=0)
        self.real = real
        self.data = wheel(code)
        self.digest = hashlib.sha256(self.data).hexdigest()
        self.jobs = []

    @contextlib.asynccontextmanager
    async def acquire(self, role):
        self.jobs.append(role)
        if role == "registry":
            yield MockBox(
                [
                    json.dumps(
                        dict(filename=FILENAME, digest=self.digest, size=len(self.data))
                    ).encode()
                ],
                self.data,
            )
        elif self.real:
            async with super().acquire(role) as box:
                yield box
        else:
            yield MockBox(
                [
                    b'{"findings":[],"changes":[],"severity":"NONE","review":false}',
                    b"installing",
                    b"importing",
                    b'{"outcome":"imported","observed":[],"imports":1}',
                ],
                b"",
            )


@pytest.mark.parametrize(
    "spec",
    ["./sample.whl", "name;marker", "https://evil.invalid", "a==*", "--x", "a[extra]", "a\nb"],
)
def test_reject_unsafe_spec(spec):
    with pytest.raises(ValueError):
        Request(command="inspect", package=spec)


def test_isolation_flags():
    args = options("image", "name", "offline")
    assert args[args.index("--network") + 1] == "none"
    for required in ("--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--rm"):
        assert required in args
    assert not {"--privileged", "-v", "--mount", "--env-file"} & set(args)


def test_cache(tmp_path):
    lock = tmp_path / "lock.json"
    lock.write_bytes(LOCK.read_bytes())
    pool = FixturePool()
    engine = Engine(pool, lock)
    stages = []

    async def run():
        req = Request(command="inspect", package="sample")
        first, second = await asyncio.gather(*(engine.job(req, stages.append) for _ in range(2)))
        assert first == second and stages.count("report_cache") == 1
        assert pool.jobs.count("offline") == 1
        await engine.job(req.model_copy(update={"fresh": True}), stages.append)
        assert stages.count("downloading") == 2
        lock.write_bytes(lock.read_bytes() + b"\n")
        await engine.job(req, stages.append)
        assert stages.count("artifact_cache") == 1
        assert pool.jobs.count("offline") == 3

    asyncio.run(run())


def test_tampering_blocks_execution():
    pool = FixturePool()
    pool.digest = "0" * 64
    with pytest.raises(ValueError):
        asyncio.run(
            Engine(pool, LOCK).job(Request(command="inspect", package="sample"), lambda s: None)
        )
    assert pool.jobs == ["registry"]


def test_api_and_client(caplog):
    caplog.set_level("INFO", logger="uvicorn.error")
    token = "x" * 48
    app = service.create_app(token)
    app.state.engine = Engine(FixturePool(), LOCK)
    api = TestClient(app, base_url="http://127.0.0.1:7790")
    job = Request(command="inspect", package="sample")

    def post(**extra):
        return api.post("/v1/jobs", json=job.model_dump(), headers=extra)

    assert post().status_code == 401
    assert post(origin="http://evil.invalid").status_code == 403
    assert post(host="evil.invalid").status_code == 403
    response = post(authorization="Bearer " + token)
    assert response.status_code == 200
    data = io.BytesIO(response.content)
    data.status = 200
    data.getheader = response.headers.get
    event = client.receive(data)
    assert b'"verdict":"PASSED"' in response.content
    assert client.result(job, event, False) == 0
    assert "sample/__init__" not in response.text
    assert "POST /v1/jobs  inspect sample" in caplog.text
    assert "installing" in caplog.text and "importing" in caplog.text
    assert "sample==1.0 | severity=NONE" in caplog.text
    assert token not in caplog.text


@pytest.mark.parametrize(
    "outcome,review,observed,verdict,code",
    [
        ("imported", False, [], "PASSED", 0),
        ("static_only", False, [], "PASSED", 0),
        ("imported", True, [], "REVIEW_REQUIRED", 2),
        ("imported", False, ["fs_read"], "REVIEW_REQUIRED", 2),
        ("blocked", True, ["env_read"], "BLOCKED", 2),
        ("incomplete", True, ["fs_read"], "INCONCLUSIVE", 1),
    ],
)
def test_server_verdict_and_cli(capsys, outcome, review, observed, verdict, code):
    mode = "quick" if outcome == "static_only" else "standard"
    job = Request(command="inspect", package="sample", mode=mode)

    class Scenario(FixturePool):
        @contextlib.asynccontextmanager
        async def acquire(self, role):
            async with super().acquire(role) as box:
                if role == "offline":
                    lines = list(box.lines)
                    changes = ["dynamic_code"] if review else []
                    lines[0] = json.dumps(
                        dict(json.loads(lines[0]), review=review, changes=changes)
                    ).encode()
                    lines[-1] = json.dumps(
                        dict(outcome=outcome, observed=observed, imports=int(outcome == "imported"))
                    ).encode()
                    box.lines = iter(lines)
                yield box

    engine = Engine(Scenario(), LOCK)

    async def run():
        return [frame async for frame in service.stream(engine, job)]

    frame = asyncio.run(run())[-1][6:]
    assert json.loads(frame)["report"]["verdict"] == verdict
    event = Event.model_validate_json(frame)
    assert engine.history[0].verdict == verdict
    assert client.result(job, event, False) == code
    output = capsys.readouterr().out
    assert "VERDICT: " + verdict.replace("_", " ") in output
    meaning = output.splitlines()[-1]
    expected = {
        "PASSED": "nothing that requires review",
        "REVIEW_REQUIRED": "dynamic code execution" if review else "reading files",
        "BLOCKED": "blocked reading environment variables",
        "INCONCLUSIVE": "could not complete the import test",
    }
    assert expected[verdict] in meaning
    assert ("static checks only" in output) == (mode == "quick")
    assert client.result(job, event, True) == code
    raw = capsys.readouterr().out
    assert meaning not in raw
    assert json.loads(raw)["report"]["verdict"] == verdict
    if code:
        altered = json.loads(frame)
        altered["report"]["verdict"] = "PASSED"
        with pytest.raises(ValueError):
            Event.model_validate(altered)


def test_no_fallback(monkeypatch, tmp_path):
    monkeypatch.setattr(management, "HOME", tmp_path)
    monkeypatch.setattr("sys.argv", ["capguard", "install", "sample"])
    monkeypatch.delenv("CAPGUARD_TOKEN", raising=False)
    assert client.main() == 1


def test_status_authentication():
    key = "t" * 64
    app = service.create_app(key)
    app.state.engine = Engine(FixturePool(), LOCK)
    api = TestClient(app, base_url="http://127.0.0.1:7790")
    assert api.get("/v1/status").status_code == 403
    challenge = "a" * 64
    headers = {
        "X-CapGuard-Challenge": challenge,
        "X-CapGuard-Auth": management.proof(key, challenge, b"request"),
    }
    assert api.get("/v1/status", headers={**headers, "Origin": "http://other"}).status_code == 403
    response = api.get("/v1/status", headers=headers)
    assert response.status_code == 200
    assert response.headers["X-CapGuard-Proof"] == management.proof(
        key, challenge, response.content
    )
    assert key not in response.text


@pytest.mark.parametrize("flags,background", [([], False), (["--background"], True)])
def test_server_launch_modes(monkeypatch, flags, background):
    monkeypatch.setattr("sys.argv", ["capguard", "server", "start", *flags])
    monkeypatch.setattr(management, "token", lambda: "t" * 64)
    monkeypatch.setattr(management, "status", lambda key: None)
    launches = []
    monkeypatch.setattr(management, "launch", lambda key, **kw: launches.append(kw))
    assert client.main() == 0
    assert launches == [{"background": background}]


def test_foreground_uses_saved_policy(monkeypatch, tmp_path):
    monkeypatch.setenv("CAPGUARD_POLICY", str(LOCK))
    monkeypatch.setattr(management, "HOME", tmp_path)
    calls = []
    monkeypatch.setattr(service, "run_controller", lambda *args: calls.append(args))
    management.launch("t" * 64)
    assert calls[0][:2] == ("t" * 64, LOCK.resolve())
    assert len(calls[0][2]) == 32
    assert not (tmp_path / "controller.log").exists()


def test_server_commands_are_idempotent(monkeypatch, tmp_path):
    monkeypatch.setenv("CAPGUARD_TOKEN", "t" * 64)
    monkeypatch.setattr(management, "HOME", tmp_path)
    info = dict(instance="a" * 32, registry=1, offline=1, pid=100)
    monkeypatch.setattr(management, "status", lambda key: info)
    monkeypatch.setattr(management, "launch", lambda key: pytest.fail("duplicate controller"))
    monkeypatch.setattr("sys.argv", ["capguard", "server", "start"])
    assert client.main() == 0
    assert management.manage("status") == 0
    assert management.manage("stop") == 1  # no local ownership marker
    assert not list(tmp_path.iterdir())
    monkeypatch.setattr(management, "status", lambda key: None)
    assert management.manage("stop") == 0
    assert management.manage("status") == 1


def test_refuse_bad_server_policy(monkeypatch, tmp_path):
    policy = tmp_path / "bad.json"
    monkeypatch.setenv("CAPGUARD_POLICY", str(policy))
    with pytest.raises(RuntimeError, match="Missing"):
        management.launch("t" * 64)
    policy.write_text("{}")
    with pytest.raises(RuntimeError, match="Invalid"):
        management.launch("t" * 64)


def test_refuse_untrusted_fields():
    with pytest.raises(ValueError):
        Event.model_validate({"stage": "failed", "source": "secret"})
    with pytest.raises(ValueError):
        Request(command="approve", package="sample==1", action="network", target="*.invalid")


def test_registry_revalidates_identity(monkeypatch, capsysbinary):
    from capguard.remote import worker

    data = wheel("pass")
    item = dict(
        filename=FILENAME,
        yanked=False,
        size=len(data),
        url="https://files.pythonhosted.org/packages/sample.whl",
        digests={"sha256": hashlib.sha256(data).hexdigest()},
    )

    def registry(host, path, limit):
        if host == "pypi.org":
            assert path == "/pypi/sample/1.0/json"
            return json.dumps(dict(info={"version": "1.0"}, urls=[item])).encode()
        assert host == "files.pythonhosted.org"
        return data

    monkeypatch.setattr(worker, "get", registry)

    def fetch():
        worker.registry(io.BytesIO(b'{"command":"inspect","package":"sample==1.0"}\nfetch\n'))

    fetch()
    assert capsysbinary.readouterr().out.endswith(data)
    item["url"] = "https://other.invalid/packages/sample.whl"
    with pytest.raises(ValueError):
        fetch()
    item["url"] = "https://files.pythonhosted.org/packages/sample.whl"
    item["digests"]["sha256"] = "0" * 64
    with pytest.raises(ValueError):
        fetch()


def test_cleanup_failure_withholds_report():
    class FailedPool(FixturePool):
        @contextlib.asynccontextmanager
        async def acquire(self, role):
            async with super().acquire(role) as box:
                yield box
            if role == "offline":
                raise RuntimeError("sandbox diagnostics must remain private")

    async def run():
        engine = Engine(FailedPool(), LOCK)
        events = [
            e async for e in service.stream(engine, Request(command="inspect", package="sample"))
        ]
        assert b'"stage":"failed"' in events[-1]
        event = Event.model_validate_json(events[-1][6:])
        assert event.verdict == "INCONCLUSIVE" and event.report is None
        assert client.result(Request(command="inspect", package="sample"), event, False) == 1
        assert b"diagnostics" not in b"".join(events)
        assert not engine.reports and not engine.history

    asyncio.run(run())


@pytest.mark.skipif(os.getenv("CG_TEST_DOCKER") != "1", reason="Docker smoke test")
def test_warm_worker_and_modes():
    async def run():
        pool = FixturePool(real=True)
        pool.size = 1
        engine = Engine(pool, LOCK)
        maintenance = asyncio.create_task(pool.maintain())
        try:
            async with asyncio.timeout(25):
                while not pool.idle["offline"]:
                    await asyncio.sleep(0.1)
            assert "ready" in await engine.job(Request(command="doctor"), print)
            for mode in ("quick", "standard", "deep"):
                async with asyncio.timeout(25):
                    while not pool.idle["offline"]:
                        await asyncio.sleep(0.1)
                request = Request(command="inspect", mode=mode, package="sample")
                events = [event async for event in service.stream(engine, request)]
                final = Event.model_validate_json(events[-1][6:])
                print(f"{mode}: {final.elapsed_ms} ms")
                assert final.report.imports == {"quick": 0, "standard": 1, "deep": 2}[mode]
            events = [event async for event in service.stream(engine, request)]
            cached = Event.model_validate_json(events[-1][6:])
            print(f"mock registry cache hit: {cached.elapsed_ms} ms")
            assert b"report_cache" in b"".join(events)
        finally:
            maintenance.cancel()
            await asyncio.gather(maintenance, return_exceptions=True)
            await pool.close()

    asyncio.run(run())


@pytest.mark.skipif(
    os.getenv("CG_TEST_DOCKER") != "1", reason="Requires synthetic Docker worker image"
)
@pytest.mark.parametrize(
    "code,outcome,event",
    [
        ("print('untrusted text')", "imported", None),
        ("import os\nos.getenv('SECRET_KEY')", "blocked", "env_read"),
        ("open('.env')", "blocked", "canary_read"),
        ("import definitely_missing_dep_876", "incomplete", None),
        ("import subprocess\nsubprocess.run(['whoami'])", "blocked", "subprocess_exec"),
        (
            "import socket\nsocket.create_connection(('127.0.0.1',9999))",
            "blocked",
            "network_connect",
        ),
    ],
)
def test_docker_synthetic(code, outcome, event):
    async def run():
        engine = Engine(FixturePool(code, real=True), LOCK)
        result = await engine.job(Request(command="inspect", package="sample"), print)
        report = result["report"]
        assert report.outcome == outcome
        if event:
            assert event in report.observed
        assert "untrusted text" not in report.model_dump_json()

    asyncio.run(run())
