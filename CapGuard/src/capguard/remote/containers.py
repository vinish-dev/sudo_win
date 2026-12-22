"""One request per container. Even idle containers expire without the controller."""

import asyncio
import contextlib
import logging
import os
import re
import subprocess
import time
import uuid

# Keep Ctrl+C in the controller so its shutdown handler can close Docker cleanly.
DOCKER_SESSION = (
    {"creationflags": subprocess.CREATE_NO_WINDOW}
    if os.name == "nt"
    else {"start_new_session": True}
)


async def docker(*args):
    proc = await asyncio.create_subprocess_exec(
        "docker",
        *args,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        **DOCKER_SESSION,
    )
    try:
        data, _ = await asyncio.wait_for(proc.communicate(), 10)
        if proc.returncode:
            raise RuntimeError("Docker unavailable")
        return data.strip().decode("ascii")
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()


async def image_id():
    value = await docker("image", "inspect", "--format", "{{.Id}}", "capguard-inspection:1")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", value):
        raise RuntimeError("Missing worker image")
    return value


def options(image, name, role):
    if role not in ("registry", "offline"):
        raise ValueError("Unexpected sandbox")
    return [
        "docker",
        "run",
        "--rm",
        "--init",
        "-i",
        "--pull=never",
        "--name",
        name,
        "--network",
        "none" if role == "offline" else "bridge",
        "--read-only",
        "--user",
        "65532:65532",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=768m",
        "--memory-swap=768m",
        "--cpus=1",
        "--pids-limit=48",
        "--ulimit",
        "nofile=128:128",
        "--log-driver=none",
        # Prevent Docker CLI proxy defaults from injecting host credentials.
        *(
            f"--env={key}="
            for name in ("http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy")
            for key in (name, name.upper())
        ),
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,noexec,size=512m,mode=1777",
        image,
        role,
    ]


class Box:
    def __init__(self, proc, name):
        self.proc = proc
        self.name = name
        self.started = time.monotonic()

    @classmethod
    async def start(cls, image, role):
        name = "cg-" + uuid.uuid4().hex
        proc = await asyncio.create_subprocess_exec(
            *options(image, name, role),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            limit=8192,
            **DOCKER_SESSION,
        )
        box = cls(proc, name)
        try:
            if await asyncio.wait_for(box.line(), 15) != b"ready":
                raise RuntimeError("Worker not ready")
            return box
        except BaseException:
            await box.close()
            raise

    async def send(self, *chunks):
        for chunk in chunks:
            self.proc.stdin.write(chunk)
            await self.proc.stdin.drain()

    async def line(self):
        line = await self.proc.stdout.readline()
        if not line.endswith(b"\n") or len(line) > 4096:
            raise ValueError("Invalid worker frame")
        return line[:-1]

    async def finish(self):
        self.proc.stdin.close()
        if await self.proc.stdout.read(1) or await self.proc.wait() != 0:
            raise RuntimeError("Sandbox failed")

    async def close(self):
        self.proc.stdin.close()
        if self.proc.returncode is None:
            with contextlib.suppress(RuntimeError):
                await docker("rm", "-f", self.name)
            if self.proc.returncode is None:
                self.proc.kill()
            # Drain bounded asyncio pipe buffers even when rejecting excess output.
            await self.proc.communicate()
        if await docker("ps", "-aq", "--filter", f"name=^/{self.name}$"):
            raise RuntimeError("Sandbox cleanup failed")


class Pool:
    def __init__(self, image, size=2):
        self.image = image
        self.size = size
        self.idle = {"registry": [], "offline": []}
        self.refill = asyncio.Event()
        self.refill.set()

    async def maintain(self):
        # A worker can become ready just as shutdown requests cancellation.
        # Never start another refill cycle while a cancellation is pending.
        while not asyncio.current_task().cancelling():
            self.refill.clear()
            try:
                for role, boxes in self.idle.items():
                    for box in boxes.copy():
                        if box in boxes and (
                            box.proc.returncode is not None or time.monotonic() - box.started > 45
                        ):
                            boxes.remove(box)
                            await box.close()
                    if len(boxes) < self.size:
                        boxes.append(await Box.start(self.image, role))
                        self.refill.set()
            except (RuntimeError, OSError, ValueError, TimeoutError):
                pass
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self.refill.wait(), 5)

    @contextlib.asynccontextmanager
    async def acquire(self, role):
        if self.idle[role]:
            box = self.idle[role].pop()
            self.refill.set()
        else:
            box = await Box.start(self.image, role)
        log = logging.getLogger("uvicorn.error")
        job = asyncio.current_task().get_name()
        try:
            log.info("[%s] Assigned %s worker %s", job, role, box.name)
            yield box
            await box.finish()
        finally:
            await asyncio.shield(box.close())
            log.info("[%s] Removed %s worker %s", job, role, box.name)

    async def close(self):
        await asyncio.gather(*(box.close() for boxes in self.idle.values() for box in boxes))
