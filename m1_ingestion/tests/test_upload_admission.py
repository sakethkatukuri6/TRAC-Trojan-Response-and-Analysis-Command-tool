"""Overloaded upload routes must not consume a rejected request body."""
import asyncio
from contextlib import asynccontextmanager
import io
from types import SimpleNamespace

from fastapi import Depends, FastAPI, HTTPException
import httpx
import pytest
from starlette.requests import ClientDisconnect

import m1_ingestion.app as m1
from m1_ingestion.admission import configure_upload_admission
from m1_ingestion.uploads import SampleUpload, receive_sample_upload
from m1_ingestion.tests.test_upload_streaming import REAL_ASYNC_CLIENT, endpoint, multipart, streamed_request
from m7_core.api.app import create_app
from m7_core.api.auth import create_user_token
from m8_ui_devops.auth import COOKIE_NAME
from m8_ui_devops.cli import create_dashboard_app


@pytest.mark.parametrize("factory", [create_app, create_dashboard_app])
@pytest.mark.parametrize("setting", ["", "0", "-1", "1.5", "unlimited"])
def test_invalid_upload_capacity_prevents_service_startup(monkeypatch, factory, setting):
    monkeypatch.setenv("TRAC_MAX_CONCURRENT_UPLOADS", setting)
    with pytest.raises(ValueError, match="TRAC_MAX_CONCURRENT_UPLOADS"):
        factory()


@pytest.fixture
def one_slot_endpoint(endpoint, monkeypatch):
    previous = endpoint.app.state.sample_upload_slots
    monkeypatch.setenv("TRAC_MAX_CONCURRENT_UPLOADS", "1")
    configure_upload_admission(endpoint.app)
    try:
        yield endpoint
    finally:
        endpoint.app.state.sample_upload_slots = previous


@asynccontextmanager
async def held_uploads(endpoint, body, content_type, count=2):
    release = asyncio.Event()
    entered = [asyncio.Event() for _ in range(count)]

    async def hold_upload(ready):
        async def chunks():
            ready.set()
            yield body[:80]
            await release.wait()
            raise ClientDisconnect()

        async with REAL_ASYNC_CLIENT(
            transport=httpx.ASGITransport(app=endpoint.app), base_url="http://testserver",
            headers={**dict(endpoint.client.headers), "Content-Type": content_type},
            cookies=endpoint.client.cookies,
        ) as client:
            return await client.post(endpoint.path, content=chunks())

    active = [asyncio.create_task(hold_upload(ready)) for ready in entered]
    results = []
    try:
        await asyncio.wait_for(asyncio.gather(*(ready.wait() for ready in entered)), timeout=5)
        yield results
    finally:
        release.set()
        results.extend(await asyncio.wait_for(asyncio.gather(*active), timeout=5))


@pytest.mark.asyncio
async def test_full_capacity_rejects_before_reading_bytes_and_recovers_after_disconnects(endpoint):
    body, content_type = multipart([("file", "benign.bin", b"TRAC-ADMISSION-BENIGN-SAMPLE")])
    async with held_uploads(endpoint, body, content_type) as results:
        response, consumed = await streamed_request(endpoint, body, content_type)
        assert response.status_code == 503, response.text
        assert response.json()["detail"]["code"] == "UPLOAD_CAPACITY_EXCEEDED"
        assert response.headers["Retry-After"] == "1"
        assert response.headers["Cache-Control"] == "no-store"
        assert consumed == []
        assert not list(endpoint.storage.glob("*.vault"))

    assert [result.status_code for result in results] == [400, 400]
    accepted, _ = await streamed_request(endpoint, body, content_type)
    assert accepted.status_code == (200 if endpoint.name == "m8" else 202), accepted.text


@pytest.mark.asyncio
@pytest.mark.parametrize("endpoint", ["m7"], indirect=True)
async def test_m7_preserves_m1_overload_response_and_recovers_its_own_capacity(one_slot_endpoint):
    endpoint = one_slot_endpoint
    body, content_type = multipart([("file", "benign.bin", b"TRAC-UPSTREAM-OVERLOAD-SAMPLE")])
    upstream = SimpleNamespace(app=m1.app, path="/samples", client=endpoint.client)
    async with held_uploads(upstream, body, content_type):
        response, _ = await streamed_request(endpoint, body, content_type)
        assert response.status_code == 503, response.text
        assert response.json()["detail"]["code"] == "UPLOAD_CAPACITY_EXCEEDED"
        assert response.headers["Retry-After"] == "1"
        assert response.headers["Cache-Control"] == "no-store"
        assert not list(endpoint.storage.glob("*.vault"))

    accepted, _ = await streamed_request(endpoint, body, content_type)
    assert accepted.status_code == 202, accepted.text


@pytest.mark.asyncio
@pytest.mark.parametrize("credentials,status_code", [("missing", 401), ("observer", 403)])
async def test_authentication_precedes_admission_even_when_full(one_slot_endpoint, credentials, status_code):
    endpoint = one_slot_endpoint
    body, content_type = multipart([("file", "benign.bin", b"TRAC-AUTH-FIRST-ADMISSION")])
    reads = []

    async def untrusted_body():
        reads.append(True)
        yield body

    headers = {"Content-Type": content_type}
    cookies = {}
    if credentials == "observer":
        token = create_user_token("unprivileged_upload_user", "observer")
        if endpoint.name == "m8":
            cookies[COOKIE_NAME] = token
        else:
            headers["Authorization"] = f"Bearer {token}"
    async with held_uploads(endpoint, body, content_type, count=1):
        async with REAL_ASYNC_CLIENT(
            transport=httpx.ASGITransport(app=endpoint.app), base_url="http://testserver", cookies=cookies,
        ) as client:
            denied = await client.post(endpoint.path, content=untrusted_body(), headers=headers)
            assert denied.status_code == status_code, denied.text
            assert reads == []
            health_path = {"m1": "/health", "m7": "/api/v1/health", "m8": "/api/health"}[endpoint.name]
            assert (await client.get(health_path)).status_code == 200

        still_full, consumed = await streamed_request(endpoint, body, content_type)
        assert still_full.status_code == 503
        assert consumed == []


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["headers", "truncated", "empty", "oversized", "disconnect", "cancel"])
async def test_failed_upload_releases_the_only_slot(one_slot_endpoint, monkeypatch, failure):
    endpoint = one_slot_endpoint
    body, content_type = multipart([("file", "benign.bin", b"TRAC-RELEASE-AFTER-FAILURE")])
    if failure == "cancel":
        ready = asyncio.Event()

        async def incomplete_body():
            ready.set()
            yield body[:80]
            await asyncio.Event().wait()

        async def pending_request():
            async with REAL_ASYNC_CLIENT(
                transport=httpx.ASGITransport(app=endpoint.app), base_url="http://testserver",
                headers={**dict(endpoint.client.headers), "Content-Type": content_type},
                cookies=endpoint.client.cookies,
            ) as client:
                await client.post(endpoint.path, content=incomplete_body())

        pending = asyncio.create_task(pending_request())
        try:
            await asyncio.wait_for(ready.wait(), timeout=5)
        finally:
            pending.cancel()
            with pytest.raises(asyncio.CancelledError):
                await pending
    else:
        with monkeypatch.context() as patch:
            rejected_body, rejected_type = body, content_type
            if failure == "headers":
                rejected_type = "application/octet-stream"
            elif failure == "truncated":
                rejected_body = body[:-15]
            elif failure == "empty":
                rejected_body, rejected_type = multipart([("file", "empty.bin", b"")])
            elif failure == "oversized":
                from m1_ingestion import uploads
                patch.setattr(uploads, "MAX_FILE_SIZE", 8)
            response, _ = await streamed_request(
                endpoint, rejected_body, rejected_type,
                interrupt=failure == "disconnect",
            )
            assert response.status_code == {"headers": 400, "truncated": 400, "empty": 422, "oversized": 413, "disconnect": 400}[failure]

    assert not list(endpoint.storage.glob("*.vault"))
    # Two sequential successes catch both a permanently leaked slot and a
    # success path that forgets to return its reservation.
    for expected_duplicate in (False, True):
        response, _ = await streamed_request(endpoint, body, content_type)
        expected_status = 200 if endpoint.name == "m8" or expected_duplicate else 202
        assert response.status_code == expected_status, response.text


@pytest.mark.asyncio
@pytest.mark.parametrize("completion", ["success", "handler_error", "cancel_handler"])
async def test_slot_and_buffer_live_until_handler_finishes_and_release_on_every_exit(monkeypatch, completion):
    from m1_ingestion import uploads

    monkeypatch.setenv("TRAC_MAX_CONCURRENT_UPLOADS", "1")
    app = FastAPI()
    configure_upload_admission(app)
    handler_started, finish = asyncio.Event(), asyncio.Event()
    buffers = []

    def tracked_buffer():
        buffer = io.BytesIO()
        buffers.append(buffer)
        return buffer

    monkeypatch.setattr(uploads, "io", SimpleNamespace(BytesIO=tracked_buffer))

    @app.post("/upload")
    async def slow_handler(fail: bool = False, upload: SampleUpload = Depends(receive_sample_upload)):
        handler_started.set()
        await finish.wait()
        if fail:
            raise HTTPException(500, "Controlled handler failure")
        return {"size": upload.size}

    body, content_type = multipart([("file", "benign.bin", b"TRAC-HELD-THROUGH-HANDLER")])
    reads = []

    async def rejected_body():
        reads.append(True)
        yield body

    async with REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver",
        headers={"Content-Type": content_type},
    ) as client:
        first = asyncio.create_task(client.post("/upload", params={"fail": completion == "handler_error"}, content=body))
        try:
            await asyncio.wait_for(handler_started.wait(), timeout=5)
            assert len(buffers) == 1 and not buffers[0].closed
            overloaded = await client.post("/upload", content=rejected_body())
            assert overloaded.status_code == 503
            assert reads == [] and len(buffers) == 1
            if completion == "cancel_handler":
                first.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await first
            else:
                finish.set()
                result = await asyncio.wait_for(first, timeout=5)
                assert result.status_code == (500 if completion == "handler_error" else 200)
        finally:
            finish.set()
            if not first.done():
                first.cancel()
                await asyncio.gather(first, return_exceptions=True)
        assert buffers[0].closed
        recovered = await client.post("/upload", content=body)
        assert recovered.status_code == 200
        assert recovered.json() == {"size": 25}
        assert len(buffers) == 2 and buffers[1].closed
