"""A stalled or continuously trickling upload must eventually release its slot."""
import asyncio
import io
import time
from types import SimpleNamespace

from fastapi import Depends, FastAPI
import httpx
import pytest

from m1_ingestion import uploads
import m1_ingestion.app as m1
from m1_ingestion.admission import configure_upload_admission
from m1_ingestion.tests.test_upload_streaming import REAL_ASYNC_CLIENT, endpoint, multipart, streamed_request
from m1_ingestion.uploads import SampleUpload, receive_sample_upload
from m7_core.api.app import create_app
from m8_ui_devops.cli import create_dashboard_app


@pytest.fixture
def timed_endpoint(endpoint, monkeypatch):
    previous_slots = endpoint.app.state.sample_upload_slots
    previous_timeout = endpoint.app.state.upload_receive_timeout_seconds
    monkeypatch.setenv("TRAC_MAX_CONCURRENT_UPLOADS", "1")
    monkeypatch.setenv("TRAC_UPLOAD_RECEIVE_TIMEOUT_SECONDS", "0.1")
    configure_upload_admission(endpoint.app)
    try:
        yield endpoint
    finally:
        endpoint.app.state.sample_upload_slots = previous_slots
        endpoint.app.state.upload_receive_timeout_seconds = previous_timeout


@pytest.mark.parametrize("factory", [create_app, create_dashboard_app])
@pytest.mark.parametrize("setting", ["", "0", "-1", "NaN", "inf", "-inf", "1e309", "unlimited"])
def test_invalid_receipt_deadline_prevents_service_startup(monkeypatch, factory, setting):
    monkeypatch.setenv("TRAC_UPLOAD_RECEIVE_TIMEOUT_SECONDS", setting)
    with pytest.raises(ValueError, match="TRAC_UPLOAD_RECEIVE_TIMEOUT_SECONDS"):
        factory()


@pytest.mark.asyncio
@pytest.mark.parametrize("stall", ["before_bytes", "after_prefix", "after_boundary"])
async def test_receipt_timeout_stops_the_reader_closes_buffers_and_recovers_capacity(timed_endpoint, monkeypatch, stall):
    endpoint = timed_endpoint
    payload = b"TRAC-BENIGN-TIMEOUT-RECOVERY"
    body, content_type = multipart([("file", "benign.bin", payload)])
    buffers, consumed = [], []
    stream_closed = asyncio.Event()

    def tracked_buffer():
        buffer = io.BytesIO()
        buffers.append(buffer)
        return buffer

    monkeypatch.setattr(uploads, "io", SimpleNamespace(BytesIO=tracked_buffer))

    async def stalled_body():
        try:
            if stall != "before_bytes":
                consumed.append("prefix")
                split = len(body) if stall == "after_boundary" else body.index(payload) + 5
                yield body[:split]
            await asyncio.sleep(0.35)
            consumed.append("late")
            yield body if stall == "before_bytes" else body[split:]
        finally:
            stream_closed.set()

    async with REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=endpoint.app), base_url="http://testserver",
        headers={**dict(endpoint.client.headers), "Content-Type": content_type},
        cookies=endpoint.client.cookies,
    ) as client:
        response = await asyncio.wait_for(client.post(endpoint.path, content=stalled_body()), timeout=3)
    assert response.status_code == 408, response.text
    assert response.json()["detail"]["code"] == "UPLOAD_RECEIVE_TIMEOUT"
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Connection"] == "close"
    assert stream_closed.is_set()
    assert "late" not in consumed
    assert len(buffers) == 1 and buffers[0].closed
    assert not list(endpoint.storage.glob("*.vault"))

    # A successful follow-up and duplicate catch leaks on timeout and success.
    for duplicate in (False, True):
        recovered, _ = await streamed_request(endpoint, body, content_type)
        assert recovered.status_code == (200 if endpoint.name == "m8" or duplicate else 202), recovered.text


@pytest.mark.asyncio
async def test_receipt_deadline_does_not_reset_when_the_client_keeps_sending(timed_endpoint):
    endpoint = timed_endpoint
    body, content_type = multipart([("file", "drip.bin", b"TRAC-BENIGN-TRICKLE-SAMPLE")])
    sent = []

    async def trickling_body():
        for start in range(0, len(body), 4):
            sent.append(start)
            yield body[start:start + 4]
            await asyncio.sleep(0.025)

    async with REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=endpoint.app), base_url="http://testserver",
        headers={**dict(endpoint.client.headers), "Content-Type": content_type},
        cookies=endpoint.client.cookies,
    ) as client:
        response = await asyncio.wait_for(client.post(endpoint.path, content=trickling_body()), timeout=3)
    assert response.status_code == 408, response.text
    assert len(sent) * 4 < len(body)
    assert not list(endpoint.storage.glob("*.vault"))


@pytest.mark.asyncio
@pytest.mark.parametrize("endpoint", ["m1"], indirect=True)
async def test_deadline_is_checked_even_when_buffered_parser_work_does_not_yield(timed_endpoint, monkeypatch):
    endpoint = timed_endpoint
    original_callback = uploads._SampleMultipartReader.on_part_data

    def slow_parser_callback(reader, data, start, end):
        original_callback(reader, data, start, end)
        # A scheduled asyncio timer cannot run while a callback occupies the
        # loop. Receipt must also check its absolute deadline after parsing.
        time.sleep(0.15)

    monkeypatch.setattr(uploads._SampleMultipartReader, "on_part_data", slow_parser_callback)
    body, content_type = multipart([("file", "benign.bin", b"TRAC-BUFFERED-PARSER-DEADLINE")])
    response, _ = await streamed_request(endpoint, body, content_type)
    assert response.status_code == 408, response.text
    assert not list(endpoint.storage.glob("*.vault"))


@pytest.mark.asyncio
async def test_receipt_deadline_ends_before_the_handler_and_keeps_its_slot_reserved(monkeypatch):
    monkeypatch.setenv("TRAC_MAX_CONCURRENT_UPLOADS", "1")
    monkeypatch.setenv("TRAC_UPLOAD_RECEIVE_TIMEOUT_SECONDS", "0.05")
    app = FastAPI()
    configure_upload_admission(app)
    started, finish = asyncio.Event(), asyncio.Event()

    @app.post("/upload")
    async def slow_handler(upload: SampleUpload = Depends(receive_sample_upload)):
        started.set()
        await finish.wait()
        return {"size": upload.size}

    body, content_type = multipart([("file", "benign.bin", b"TRAC-HANDLER-TIMER-SCOPE")])
    async with REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver",
        headers={"Content-Type": content_type},
    ) as client:
        first = asyncio.create_task(client.post("/upload", content=body))
        try:
            await asyncio.wait_for(started.wait(), timeout=3)
            await asyncio.sleep(0.15)
            assert not first.done(), "The receipt timer must not cancel the handler"
            assert (await client.post("/upload", content=body)).status_code == 503
            finish.set()
            assert (await asyncio.wait_for(first, timeout=3)).status_code == 200
        finally:
            finish.set()
            if not first.done():
                first.cancel()
                await asyncio.gather(first, return_exceptions=True)
        assert (await client.post("/upload", content=body)).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("endpoint", ["m7"], indirect=True)
@pytest.mark.usefixtures("short_upstream_deadline")
async def test_m7_preserves_a_real_m1_receipt_timeout_and_releases_its_own_slot(timed_endpoint, monkeypatch):
    endpoint = timed_endpoint

    class DelayedIntakeTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            async def delayed_body():
                async for chunk in request.stream:
                    await asyncio.sleep(0.2)
                    yield chunk

            forwarded = httpx.Request(request.method, request.url, headers=request.headers, content=delayed_body())
            return await httpx.ASGITransport(app=m1.app).handle_async_request(forwarded)

    def delayed_m1_client(*args, **kwargs):
        kwargs["transport"] = DelayedIntakeTransport()
        return REAL_ASYNC_CLIENT(*args, **kwargs)

    body, content_type = multipart([("file", "benign.bin", b"TRAC-REAL-UPSTREAM-RECEIPT-TIMEOUT")])
    with monkeypatch.context() as patch:
        # Only delay the wire. Both signed-token checks, the real multipart
        # sender and parser, and the actual M1 deadline execute.
        patch.setattr(httpx, "AsyncClient", delayed_m1_client)
        response, _ = await streamed_request(endpoint, body, content_type)
    assert response.status_code == 408, response.text
    assert response.json()["detail"]["code"] == "UPLOAD_RECEIVE_TIMEOUT"
    assert response.headers["Cache-Control"] == "no-store"
    assert not list(endpoint.storage.glob("*.vault"))
    recovered, _ = await streamed_request(endpoint, body, content_type)
    assert recovered.status_code == 202, recovered.text


@pytest.fixture
def short_upstream_deadline():
    # State stores attributes outside __dict__; restore explicitly so pytest's
    # dynamic-attribute undo cannot delete M1's startup configuration.
    previous = m1.app.state.upload_receive_timeout_seconds
    m1.app.state.upload_receive_timeout_seconds = 0.05
    try:
        yield
    finally:
        m1.app.state.upload_receive_timeout_seconds = previous
