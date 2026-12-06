"""Bounded multipart intake without UploadFile's plaintext disk spooling.

Sample routes consume Request.stream() directly. Do not add File/Form body
parameters to those routes: FastAPI would parse and spool the body before this
dependency can enforce its limits. Only the encrypted M1 vault persists bytes.
The existing analyzers still need a complete, size-capped sample in RAM.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import asyncio
import io
from typing import AsyncIterator, Optional

from fastapi import HTTPException, Request
from starlette.requests import ClientDisconnect

try:
    from python_multipart import MultipartParser
    from python_multipart.exceptions import MultipartParseError
    from python_multipart.multipart import parse_options_header
except ImportError:  # compatibility with older python-multipart distributions
    from multipart import MultipartParser
    from multipart.exceptions import MultipartParseError
    from multipart.multipart import parse_options_header

from m1_ingestion.vault import MAX_FILE_SIZE
from m1_ingestion.admission import reserve_upload_slot, upload_receive_timeout_error
from m7_core.contract.loader import get_openapi_spec

MAX_MULTIPART_OVERHEAD = 64 * 1024
MAX_METADATA_BYTES = 8 * 1024
PARSER_CHUNK_SIZE = 64 * 1024


@dataclass
class SampleUpload:
    data: io.BytesIO
    filename: str
    content_type: str
    size: int
    archive_password: Optional[str] = None
    submitter: Optional[str] = None


def sample_upload_openapi(include_submitter: bool = False) -> dict:
    """Keep the published multipart interface while bypassing form auto-parsing."""
    operation = get_openapi_spec()["paths"]["/samples"]["post"]
    body = deepcopy(operation["requestBody"])
    if include_submitter:
        schema = body["content"]["multipart/form-data"]["schema"]
        schema["properties"]["submitter"] = {"type": "string"}
    return {
        "requestBody": body,
        "responses": {code: deepcopy(operation["responses"][code]) for code in ("408", "503")},
    }


class _SampleMultipartReader:
    def __init__(self):
        self.data = io.BytesIO()
        self.size = 0
        self.filename = "sample.bin"
        self.content_type = "application/octet-stream"
        self.fields: dict[str, str] = {}
        self.seen: set[bytes] = set()
        self.ended = False
        self.header_bytes = 0
        self.part_name = b""
        self.header_name = bytearray()
        self.header_value = bytearray()
        self.headers: dict[bytes, bytes] = {}
        self.field_data = bytearray()

    def on_part_begin(self):
        self.part_name = b""
        self.headers = {}
        self.field_data.clear()

    def _header_data(self, target: bytearray, data: bytes, start: int, end: int):
        self.header_bytes += end - start
        if self.header_bytes > MAX_METADATA_BYTES:
            raise HTTPException(413, "Multipart headers exceed the metadata limit")
        target.extend(data[start:end])

    def on_header_field(self, data: bytes, start: int, end: int):
        self._header_data(self.header_name, data, start, end)

    def on_header_value(self, data: bytes, start: int, end: int):
        self._header_data(self.header_value, data, start, end)

    def on_header_end(self):
        name = bytes(self.header_name).lower()
        if name in self.headers:
            raise HTTPException(400, "Duplicate multipart header")
        self.headers[name] = bytes(self.header_value)
        self.header_name.clear()
        self.header_value.clear()

    def on_headers_finished(self):
        disposition, options = parse_options_header(self.headers.get(b"content-disposition"))
        name = options.get(b"name", b"")
        if disposition != b"form-data" or name not in (b"file", b"archive_password", b"submitter"):
            raise HTTPException(400, "Unsupported multipart field")
        if name in self.seen:
            raise HTTPException(400, "Duplicate multipart field; submit exactly one file")
        if name == b"file":
            if b"filename" not in options:
                raise HTTPException(422, "The file field must include a filename")
            self.filename = options[b"filename"].decode("utf-8", errors="replace") or "sample.bin"
            self.content_type = self.headers.get(b"content-type", b"application/octet-stream").decode("latin-1")
        elif b"filename" in options:
            raise HTTPException(400, "Only the file field may contain a file")
        self.seen.add(name)
        self.part_name = name

    def on_part_data(self, data: bytes, start: int, end: int):
        if self.part_name == b"file":
            # Check before storing the next bytes, independently of Content-Length.
            if self.size + end - start > MAX_FILE_SIZE:
                raise HTTPException(413, f"File exceeds the {MAX_FILE_SIZE} byte upload cap")
            self.data.write(data[start:end])
            self.size += end - start
        else:
            if len(self.field_data) + end - start > MAX_METADATA_BYTES:
                raise HTTPException(413, "Multipart field exceeds the metadata limit")
            self.field_data.extend(data[start:end])

    def on_part_end(self):
        if self.part_name != b"file":
            try:
                self.fields[self.part_name.decode("ascii")] = self.field_data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise HTTPException(400, "Multipart fields must be UTF-8 text") from exc

    def on_end(self):
        self.ended = True

    def finish(self) -> SampleUpload:
        if not self.ended:
            raise HTTPException(400, "Incomplete multipart upload")
        if b"file" not in self.seen:
            raise HTTPException(422, "A file is required")
        if self.size == 0:
            raise HTTPException(422, "Uploaded file is empty")
        self.data.seek(0)
        return SampleUpload(
            data=self.data, filename=self.filename, content_type=self.content_type, size=self.size,
            archive_password=self.fields.get("archive_password") or None,
            submitter=self.fields.get("submitter") or None,
        )


async def _read_multipart_sample(request: Request, reader: _SampleMultipartReader, boundary: bytes, body_cap: int, deadline: float) -> SampleUpload:
    callbacks = {name: getattr(reader, name) for name in (
        "on_part_begin", "on_part_data", "on_part_end", "on_header_field",
        "on_header_value", "on_header_end", "on_headers_finished", "on_end",
    )}
    parser = MultipartParser(boundary, callbacks)
    received = 0
    clock = asyncio.get_running_loop().time
    try:
        async for chunk in request.stream():
            if clock() >= deadline:
                raise asyncio.TimeoutError()
            received += len(chunk)
            if received > body_cap:
                raise HTTPException(413, "Multipart upload exceeds the request size limit")
            # Bound parser work per callback, and check the absolute deadline
            # even if a prebuffered stream never suspends between its chunks.
            for start in range(0, len(chunk), PARSER_CHUNK_SIZE):
                parser.write(chunk[start:start + PARSER_CHUNK_SIZE])
                if clock() >= deadline:
                    raise asyncio.TimeoutError()
        parser.finalize()
        return reader.finish()
    except (MultipartParseError, ClientDisconnect) as exc:
        raise HTTPException(400, "Malformed or interrupted multipart upload") from exc


async def receive_sample_upload(request: Request) -> AsyncIterator[SampleUpload]:
    """Read one sample with bounded metadata, never creating a temporary file.

    Authentication dependencies must precede this one on protected routes.
    Admission precedes buffer allocation/body reads and lasts through the handler.
    A total receipt deadline cancels stalled readers before yielding to the handler.
    Cleanup runs on rejection, disconnect, handler failure, or normal completion.
    """
    with reserve_upload_slot(request):
        content_type, options = parse_options_header(request.headers.get("content-type"))
        boundary = options.get(b"boundary", b"")
        if content_type != b"multipart/form-data" or not boundary or len(boundary) > 200:
            raise HTTPException(400, "Expected multipart/form-data with a valid boundary")

        body_cap = MAX_FILE_SIZE + MAX_MULTIPART_OVERHEAD
        content_length = request.headers.get("content-length")
        if content_length is not None:
            if not content_length.isascii() or not content_length.isdecimal():
                raise HTTPException(400, "Invalid Content-Length")
            if len(content_length) > 20 or int(content_length) > body_cap:
                raise HTTPException(413, "Multipart upload exceeds the request size limit")

        reader = _SampleMultipartReader()
        try:
            timeout = request.app.state.upload_receive_timeout_seconds
            deadline = asyncio.get_running_loop().time() + timeout
            try:
                upload = await asyncio.wait_for(
                    _read_multipart_sample(request, reader, boundary, body_cap, deadline), timeout=timeout,
                )
            except asyncio.TimeoutError:
                raise upload_receive_timeout_error(
                    close_connection=request.scope.get("http_version", "1.1") in ("1.0", "1.1"),
                ) from None
            # The receipt timer ends here. Keep the admission reservation and
            # sample buffer alive for the handler without timing out analysis.
            yield upload
        finally:
            reader.data.close()
