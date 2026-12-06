"""Sample uploads must reach the encrypted vault without plaintext temp files.

Exercise the HTTP boundary, not an UploadFile constructed by the test: automatic
multipart parsing happens before handlers and was invisible to the old tests.
"""
import hashlib
import io
import tempfile
import asyncio
from types import SimpleNamespace

import httpx
import pytest
import starlette.formparsers
from fastapi.testclient import TestClient
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from starlette.requests import Request
from starlette.requests import ClientDisconnect

import m1_ingestion.app as m1
from m1_ingestion.vault import SampleVault
from m7_core.api.app import create_app
from m7_core.api.auth import create_user_token
from m7_core.database import get_db, init_db
from m8_ui_devops.auth import COOKIE_NAME
from m8_ui_devops.cli import create_dashboard_app

REAL_ASYNC_CLIENT = httpx.AsyncClient
MARKER = b"TRAC-UPLOAD-MUST-STAY-IN-MEMORY!\n"
LARGE_BENIGN_PAYLOAD = MARKER * 40000  # larger than Starlette's 1 MiB spool threshold


def multipart(parts):
    boundary = b"trac-streaming-regression"
    chunks = []
    for name, filename, data in parts:
        disposition = f'Content-Disposition: form-data; name="{name}"'
        if filename is not None:
            disposition += f'; filename="{filename}"'
        chunks.extend((b"--" + boundary + b"\r\n", disposition.encode() + b"\r\n\r\n", data, b"\r\n"))
    chunks.append(b"--" + boundary + b"--\r\n")
    return b"".join(chunks), f"multipart/form-data; boundary={boundary.decode()}"


@pytest.fixture(params=("m1", "m7", "m8"))
def endpoint(request, tmp_path, monkeypatch):
    storage = tmp_path / "vault"
    monkeypatch.setenv("VAULT_STORAGE_PATH", str(storage))
    monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("TRAC_CAPE_URL", raising=False)
    vault = SampleVault(storage_dir=storage)
    monkeypatch.setattr(m1, "vault", vault)
    engine = None
    token = create_user_token("upload_test_analyst", "analyst")
    if request.param == "m1":
        app, path = m1.app, "/samples"
    elif request.param == "m7":
        app, path = create_app(), "/api/v1/samples"
        monkeypatch.setenv("M1_INTAKE_URL", "http://local-m1")

        def local_m1_client(*args, **kwargs):
            kwargs["transport"] = httpx.ASGITransport(app=m1.app)
            return REAL_ASYNC_CLIENT(*args, **kwargs)

        # Replace only transport construction: the real M7 proxy, multipart
        # encoder, M1 HTTP route, and encrypted vault all execute.
        monkeypatch.setattr(httpx, "AsyncClient", local_m1_client)
    else:
        app, path = create_dashboard_app(), "/api/samples/upload"
        engine = create_engine(
            f"sqlite:///{(tmp_path / 'console.db').as_posix()}",
            connect_args={"check_same_thread": False},
        )
        init_db(engine)
        sessions = sessionmaker(bind=engine)

        def isolated_db():
            with sessions() as db:
                yield db

        app.dependency_overrides[get_db] = isolated_db

    client = TestClient(app)
    if request.param in ("m1", "m7"):
        client.headers["Authorization"] = f"Bearer {token}"
    elif request.param == "m8":
        client.cookies.set(COOKIE_NAME, token)
    yield SimpleNamespace(
        app=app, path=path, client=client, vault=vault, storage=storage, name=request.param,
    )
    client.close()
    app.dependency_overrides.clear()
    if engine is not None:
        engine.dispose()


def test_large_upload_never_allocates_plaintext_temp_files(endpoint, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("A sample upload attempted to allocate a plaintext temporary file")

    monkeypatch.setattr(starlette.formparsers, "SpooledTemporaryFile", forbidden)
    for name in ("mkstemp", "NamedTemporaryFile", "TemporaryFile", "SpooledTemporaryFile"):
        monkeypatch.setattr(tempfile, name, forbidden)

    response = endpoint.client.post(
        endpoint.path,
        files={"file": ("benign-stream.bin", io.BytesIO(LARGE_BENIGN_PAYLOAD), "application/octet-stream")},
    )
    assert response.status_code == (200 if endpoint.name == "m8" else 202), response.text
    result = response.json()
    sample = result["document"]["sample"] if endpoint.name == "m8" else result.get("sample")
    vault_id = sample["vault_id"] if sample else result["vault_id"]
    assert endpoint.vault.retrieve(vault_id) == LARGE_BENIGN_PAYLOAD
    if sample:
        assert sample["sha256"] == hashlib.sha256(LARGE_BENIGN_PAYLOAD).hexdigest()
    for stored in endpoint.storage.iterdir():
        if stored.is_file():
            assert MARKER not in stored.read_bytes(), f"Plaintext sample bytes in {stored.name}"


async def streamed_request(endpoint, body, content_type, *, chunk_size=31, headers=None, interrupt=False):
    consumed = []

    async def chunks():
        for start in range(0, len(body), chunk_size):
            consumed.append(start)
            yield body[start:start + chunk_size]
            if interrupt:
                raise ClientDisconnect()

    request_headers = {**dict(endpoint.client.headers), "Content-Type": content_type, **(headers or {})}
    async with REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=endpoint.app), base_url="http://testserver",
        headers=request_headers, cookies=endpoint.client.cookies,
    ) as client:
        response = await client.post(endpoint.path, content=chunks())
    return response, consumed


@pytest.mark.asyncio
@pytest.mark.parametrize("declared_length", [None, "1"])
async def test_chunked_file_cap_stops_receiving_before_the_remaining_body(endpoint, monkeypatch, declared_length):
    from m1_ingestion import uploads

    monkeypatch.setattr(uploads, "MAX_FILE_SIZE", 64)
    body, content_type = multipart([("file", "too-large.bin", b"x" * 4096)])
    headers = {} if declared_length is None else {"Content-Length": declared_length}
    response, consumed = await streamed_request(endpoint, body, content_type, headers=headers)
    assert response.status_code == 413, response.text
    assert len(consumed) * 31 < len(body)
    assert not list(endpoint.storage.glob("*.vault"))


@pytest.mark.asyncio
async def test_oversized_content_length_is_rejected_before_reading_body(endpoint):
    from m1_ingestion.uploads import MAX_FILE_SIZE, MAX_MULTIPART_OVERHEAD

    body, content_type = multipart([("file", "small.bin", b"safe")])
    response, consumed = await streamed_request(
        endpoint, body, content_type,
        headers={"Content-Length": str(MAX_FILE_SIZE + MAX_MULTIPART_OVERHEAD + 1)},
    )
    assert response.status_code == 413
    assert consumed == []
    assert not list(endpoint.storage.glob("*.vault"))


@pytest.mark.asyncio
async def test_file_exactly_at_the_cap_is_accepted_across_split_boundaries(endpoint, monkeypatch):
    from m1_ingestion import uploads

    monkeypatch.setattr(uploads, "MAX_FILE_SIZE", 64)
    payload = bytes(range(64))
    body, content_type = multipart([("file", "exact.bin", payload)])
    response, _ = await streamed_request(endpoint, body, content_type, chunk_size=1)
    assert response.status_code == (200 if endpoint.name == "m8" else 202), response.text
    result = response.json()
    vault_id = result["document"]["sample"]["vault_id"] if endpoint.name == "m8" else result["vault_id"]
    assert endpoint.vault.retrieve(vault_id) == payload


@pytest.mark.parametrize("parts,expected_status", [
    ([("file", "one.bin", b"one"), ("file", "two.bin", b"two")], 400),
    ([("file", "one.bin", b"one"), ("archive_password", None, b"first-secret"), ("archive_password", None, b"second-secret")], 400),
    ([("other", "unexpected.bin", b"no")], 400),
    ([("archive_password", None, b"no-file")], 422),
    ([("file", "empty.bin", b"")], 422),
    ([("file", "one.bin", b"one"), ("submitter", None, b"a" * 8193)], 413),
])
def test_invalid_forms_are_rejected_without_persisting_partial_samples(endpoint, parts, expected_status):
    body, content_type = multipart(parts)
    response = endpoint.client.post(endpoint.path, content=body, headers={"Content-Type": content_type})
    assert response.status_code == expected_status, response.text
    assert "first-secret" not in response.text
    assert "second-secret" not in response.text
    assert not list(endpoint.storage.glob("*.vault"))


def test_truncated_multipart_is_rejected_without_persisting_partial_sample(endpoint):
    body, content_type = multipart([("file", "partial.bin", b"partial-upload")])
    response = endpoint.client.post(endpoint.path, content=body[:-15], headers={"Content-Type": content_type})
    assert response.status_code == 400
    assert not list(endpoint.storage.glob("*.vault"))


@pytest.mark.asyncio
async def test_disconnect_does_not_persist_partial_sample(endpoint):
    body, content_type = multipart([("file", "partial.bin", b"x" * 4096)])
    response, _ = await streamed_request(endpoint, body, content_type, chunk_size=200, interrupt=True)
    assert response.status_code == 400
    assert not list(endpoint.storage.glob("*.vault"))


@pytest.mark.asyncio
@pytest.mark.parametrize("endpoint", ["m1", "m7", "m8"], indirect=True)
async def test_authentication_is_checked_before_reading_any_sample_bytes(endpoint):
    endpoint.client.headers.pop("Authorization", None)
    endpoint.client.cookies.clear()
    body, content_type = multipart([("file", "untrusted.bin", b"x" * 4096)])
    response, consumed = await streamed_request(endpoint, body, content_type)
    assert response.status_code == 401
    assert consumed == []


@pytest.mark.parametrize("endpoint", ["m8"], indirect=True)
def test_archive_password_after_file_is_honored_without_temp_files(endpoint):
    import pyzipper
    from m7_core.tests.benign_pe import build_benign_pe

    payload = build_benign_pe()
    archive = io.BytesIO()
    password = "test-pässword".encode("utf-8")
    with pyzipper.AESZipFile(archive, "w", encryption=pyzipper.WZ_AES) as zipped:
        zipped.setpassword(password)
        zipped.writestr("benign.exe", payload)
    body, content_type = multipart([
        ("file", "encrypted.zip", archive.getvalue()), ("archive_password", None, password),
    ])
    response = endpoint.client.post(endpoint.path, content=body, headers={"Content-Type": content_type})
    assert response.status_code == 200, response.text
    sample = response.json()["document"]["sample"]
    assert sample["sha256"] == hashlib.sha256(payload).hexdigest()
    assert endpoint.vault.retrieve(sample["vault_id"]) == payload


def test_upload_openapi_preserves_the_published_multipart_interface(endpoint):
    body = endpoint.app.openapi()["paths"][endpoint.path]["post"]["requestBody"]
    schema = body["content"]["multipart/form-data"]["schema"]
    assert body["required"] is True
    assert schema["required"] == ["file"]
    assert schema["properties"]["file"] == {"type": "string", "format": "binary"}
    assert schema["properties"]["archive_password"]["type"] == "string"


@pytest.mark.asyncio
@pytest.mark.parametrize("parts", [[], [("file", "empty.bin", b"")]])
async def test_rejected_complete_form_closes_its_memory_buffer(parts, monkeypatch):
    from m1_ingestion import uploads

    buffers = []

    def tracked_buffer():
        buffer = io.BytesIO()
        buffers.append(buffer)
        return buffer

    monkeypatch.setattr(uploads, "io", SimpleNamespace(BytesIO=tracked_buffer))
    # Empty multipart bodies still need one final boundary for the parser.
    if not parts:
        parts = [("archive_password", None, b"infected")]
    body, content_type = multipart(parts)

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    request = Request({"type": "http", "app": m1.app, "headers": [(b"content-type", content_type.encode())]}, receive)
    dependency = uploads.receive_sample_upload(request)
    with pytest.raises(HTTPException) as error:
        await dependency.__anext__()
    assert error.value.status_code == 422
    assert len(buffers) == 1
    assert buffers[0].closed


@pytest.mark.asyncio
@pytest.mark.parametrize("handler_failure", [False, True])
async def test_consumed_buffer_closes_after_the_handler_finishes_or_fails(handler_failure):
    from m1_ingestion.uploads import receive_sample_upload

    body, content_type = multipart([("file", "buffer.bin", b"only-in-ram")])

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    request = Request({"type": "http", "app": m1.app, "headers": [(b"content-type", content_type.encode())]}, receive)
    dependency = receive_sample_upload(request)
    upload = await dependency.__anext__()
    assert upload.data.getvalue() == b"only-in-ram"
    if handler_failure:
        with pytest.raises(RuntimeError, match="consumer failed"):
            await dependency.athrow(RuntimeError("consumer failed"))
    else:
        await dependency.aclose()
    assert upload.data.closed


@pytest.mark.asyncio
async def test_cancelled_receive_closes_its_memory_buffer(monkeypatch):
    from m1_ingestion import uploads

    buffers = []

    def tracked_buffer():
        buffer = io.BytesIO()
        buffers.append(buffer)
        return buffer

    monkeypatch.setattr(uploads, "io", SimpleNamespace(BytesIO=tracked_buffer))

    async def receive():
        raise asyncio.CancelledError()

    request = Request({"type": "http", "app": m1.app, "headers": [(b"content-type", b"multipart/form-data; boundary=cancelled")]}, receive)
    with pytest.raises(asyncio.CancelledError):
        await uploads.receive_sample_upload(request).__anext__()
    assert buffers[0].closed


@pytest.mark.parametrize("headers", [
    {"Content-Type": "application/octet-stream"},
    {"Content-Type": "multipart/form-data"},
    {"Content-Type": "multipart/form-data; boundary=trac", "Content-Length": "invalid"},
])
def test_invalid_multipart_headers_are_rejected_before_intake(endpoint, headers):
    response = endpoint.client.post(endpoint.path, content=b"not-a-form", headers=headers)
    assert response.status_code == 400
    assert not list(endpoint.storage.glob("*.vault"))
