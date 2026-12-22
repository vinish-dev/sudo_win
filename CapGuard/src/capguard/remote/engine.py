"""Single-tenant remote controller. Artifacts are opaque, bounded and RAM-only."""

import asyncio
import hashlib
import json
import time
from collections import OrderedDict, deque
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import parse_wheel_filename
from pydantic import Field

from capguard.policy import approve_rule, parse_lockfile
from capguard.remote.protocol import Digest, Model, Report, Runtime, Static, inspection_verdict


class Manifest(Model):
    filename: str = Field(max_length=240, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.+!-]*\.whl$")
    size: int = Field(gt=0, le=32 * 1024 * 1024)
    digest: Digest

    def identity(self, spec):
        name, version, _, _ = parse_wheel_filename(self.filename)
        req = Requirement(spec)
        if name != req.name or not req.specifier.contains(version, prereleases=True):
            raise ValueError("Unexpected artifact")
        return f"{name}=={version}"


class Engine:
    def __init__(self, pool, lock: Path):
        self.pool = pool
        self.lock = lock
        self.artifacts = OrderedDict()
        self.reports = OrderedDict()
        self.history = deque(maxlen=10)
        self.slots = asyncio.Semaphore(3)
        self.locks = [asyncio.Lock() for _ in range(32)]
        self.policy()

    def policy(self):
        raw = self.lock.read_bytes()
        if len(raw) > 1024 * 1024 or parse_lockfile(raw.decode()).ecosystem != "python":
            raise ValueError("Invalid policy")
        return raw

    async def job(self, req, emit):
        if req.command == "ui":
            return dict(history=list(self.history))
        if req.command == "doctor":
            async with self.pool.acquire("offline") as box:
                await box.send(b'{"doctor":true}\n')
                if await box.line() != b"healthy":
                    raise RuntimeError("Worker check failed")
            return dict(ready=sum(map(len, self.pool.idle.values())))
        if req.command == "approve":
            approve_rule(
                self.lock,
                req.package.replace("==", "@"),
                req.action,
                req.target,
                confirm_critical=req.confirm_critical,
            )
            return dict(approved=True)
        async with self.locks[hash(req.package) % len(self.locks)]:
            policy = self.policy()
            report = await self.inspect(req, emit, policy)
            if self.policy() != policy:
                raise ValueError("Policy changed during inspection")
            self.history.appendleft(report)
            return dict(report=report)

    async def inspect(self, req, emit, policy):
        emit("resolving")
        async with self.pool.acquire("registry") as box:
            await box.send(req.model_dump_json().encode() + b"\n")
            meta = Manifest.model_validate_json(await box.line())
            identity = meta.identity(req.package)
            key = (
                self.pool.image,
                meta.filename,
                meta.digest,
                hashlib.sha256(policy).digest(),
                req.mode,
            )
            cached = self.reports.get(key)
            if cached and not req.fresh and time.monotonic() - cached[0] < 300:
                await box.send(b"skip\n")
                emit("report_cache")
                return cached[1]
            if not req.fresh and meta.digest in self.artifacts:
                emit("artifact_cache")
                await box.send(b"skip\n")
                data = self.artifacts[meta.digest]
                self.artifacts.move_to_end(meta.digest)
            else:
                emit("downloading")
                await box.send(b"fetch\n")
                data = await box.proc.stdout.readexactly(meta.size)
            if len(data) != meta.size or hashlib.sha256(data).hexdigest() != meta.digest:
                raise ValueError("Integrity mismatch")
        self.artifacts[meta.digest] = data
        while sum(map(len, self.artifacts.values())) > 64 * 1024 * 1024:
            self.artifacts.popitem(last=False)
        header = dict(
            **meta.model_dump(),
            policy_size=len(policy),
            mode=req.mode,
            package=identity.replace("==", "@"),
        )
        async with self.pool.acquire("offline") as box:
            emit("static")
            await box.send(json.dumps(header).encode() + b"\n", policy, data)
            static = Static.model_validate_json(await box.line())
            runtime = Runtime(observed=[], imports=0, outcome="static_only")
            if req.mode != "quick":
                for stage in ("installing", "importing"):
                    if await box.line() != stage.encode():
                        raise ValueError("Unexpected stage")
                    emit(stage)
                runtime = Runtime.model_validate_json(await box.line())
            emit("cleaning")
        report = Report(
            **static.model_dump(),
            **runtime.model_dump(),
            verdict=inspection_verdict(static, runtime),
            mode=req.mode,
            digest=meta.digest,
            package=identity,
        )
        if runtime.outcome != "incomplete":
            self.reports[key] = (time.monotonic(), report)
            while len(self.reports) > 256:
                self.reports.popitem(last=False)
        return report
