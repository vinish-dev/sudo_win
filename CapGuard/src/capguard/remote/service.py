"""One loopback controller per tenant, accessed via authenticated SSH forwarding."""

import asyncio
import contextlib
import hmac
import json
import logging
import os
import re
import secrets
import time
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import Response, StreamingResponse

from capguard.remote.containers import Pool, image_id
from capguard.remote.engine import Engine
from capguard.remote.management import proof, stop_file
from capguard.remote.protocol import Event
from capguard.remote.protocol import Request as Job

log = logging.getLogger("uvicorn.error")


async def watch_stop(app, path):
    while not path.exists():
        await asyncio.sleep(0.2)
    app.state.server.should_exit = True


@contextlib.asynccontextmanager
async def lifespan(app):
    pool = Pool(await image_id())
    app.state.engine = Engine(pool, app.state.policy)
    path = stop_file(app.state.instance) if app.state.instance else None
    if path:
        path.with_suffix(".running").touch(exist_ok=False)
    tasks = [asyncio.create_task(pool.maintain())]
    if path:
        tasks.append(asyncio.create_task(watch_stop(app, path)))
    try:
        log.info("Preparing registry and offline sandbox workers...")
        async with asyncio.timeout(40):
            while not all(pool.idle.values()):
                if tasks[0].done():
                    raise RuntimeError("Docker worker pool failed to initialize")
                await asyncio.sleep(0.1)
        log.info("Sandbox workers ready. Waiting for requests.")
        yield
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await pool.close()
        log.info("Sandbox worker cleanup complete.")
        if path:
            path.with_suffix(".running").unlink(missing_ok=True)
            path.unlink(missing_ok=True)


async def stream(engine, job):
    queue = asyncio.Queue()
    start = time.monotonic()
    job_id = secrets.token_hex(4)
    log.info("[%s] POST /v1/jobs  %s %s (%s)", job_id, job.command, job.package, job.mode)

    def send(stage, **values):
        event = Event(stage=stage, elapsed_ms=int(1000 * (time.monotonic() - start)), **values)
        # Log validated categories only. Raw worker output and approval targets stay private.
        detail = f"  verdict={event.verdict}" if event.verdict else ""
        if event.report:
            report = event.report
            detail = (
                f"  {report.package} | severity={report.severity} | "
                f"static={','.join(report.findings) or 'none'} | {report.outcome} | "
                f"observed={','.join(report.observed) or 'none'} | verdict={report.verdict}"
            )
        log.info("[%s] %6.2fs  %s%s", job_id, event.elapsed_ms / 1000, stage, detail)
        queue.put_nowait(b"data: " + event.model_dump_json(exclude_none=True).encode() + b"\n\n")

    async def run():
        try:
            async with asyncio.timeout(65):
                async with engine.slots:
                    result = await engine.job(job, send)
            send("complete", **result)
        except Exception:
            # Never forward worker output, tracebacks, paths or registry responses.
            if job.command in ("inspect", "scan", "diff", "install", "run"):
                send("failed", verdict="INCONCLUSIVE")
            else:
                send("failed")
        except asyncio.CancelledError:
            log.info("[%s] Cancelled", job_id)
            raise
        finally:
            queue.put_nowait(None)

    send("accepted")
    task = asyncio.create_task(run(), name=job_id)
    try:
        while (frame := await queue.get()) is not None:
            yield frame
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


def create_app(token):
    if len(token) < 32 or not token.isascii() or not token.isprintable():
        raise ValueError("Configure a strong CAPGUARD_TOKEN")
    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.instance = ""

    @app.get("/v1/status")
    async def status(request: Request):
        headers = request.headers
        challenge = headers.get("x-capguard-challenge", "")
        if (
            headers.get("host") != "127.0.0.1:7790"
            or "origin" in headers
            or not re.fullmatch("[0-9a-f]{64}", challenge)
            or not hmac.compare_digest(
                headers.get("x-capguard-auth", "").encode(),
                proof(token, challenge, b"request").encode(),
            )
        ):
            raise HTTPException(403)
        idle = app.state.engine.pool.idle
        log.info("GET /v1/status  authenticated")
        body = json.dumps(
            dict(
                instance=app.state.instance,
                pid=os.getpid(),
                registry=len(idle["registry"]),
                offline=len(idle["offline"]),
            )
        ).encode()
        return Response(
            body,
            media_type="application/json",
            headers={
                "Cache-Control": "no-store",
                "X-CapGuard-Proof": proof(token, challenge, body),
            },
        )

    @app.post("/v1/jobs")
    async def jobs(request: Request):
        headers = request.headers
        if headers.get("host") != "127.0.0.1:7790" or "origin" in headers:
            raise HTTPException(403)
        if not hmac.compare_digest(
            headers.get("authorization", "").encode(), b"Bearer " + token.encode()
        ):
            raise HTTPException(401)
        length = headers.get("content-length", "")
        if not length.isdigit() or len(length) > 4 or int(length) > 2048:
            raise HTTPException(413)
        try:
            job = Job.model_validate_json(await request.body())
        except ValueError:
            raise HTTPException(400) from None
        return StreamingResponse(
            stream(app.state.engine, job),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    return app


def run_controller(token, policy, instance):
    app = create_app(token)
    app.state.instance = instance
    app.state.policy = policy
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=7790,
        access_log=False,
        limit_concurrency=20,
        timeout_graceful_shutdown=75,
    )
    app.state.server = uvicorn.Server(config)
    try:
        app.state.server.run()
    except KeyboardInterrupt:
        return
    if not app.state.server.started:
        raise RuntimeError("Controller startup failed. Check Docker and the inspection image.")


def main():
    run_controller(
        os.environ.pop("CAPGUARD_TOKEN"),
        Path(os.environ["CAPGUARD_POLICY"]).resolve(),
        os.environ.pop("CAPGUARD_INSTANCE", ""),
    )


if __name__ == "__main__":
    main()
