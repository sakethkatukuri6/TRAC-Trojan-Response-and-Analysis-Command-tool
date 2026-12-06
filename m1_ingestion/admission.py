"""Immediate, per-service upload admission without an in-memory wait queue."""
from contextlib import contextmanager
import math
import os
from threading import BoundedSemaphore

from fastapi import FastAPI, HTTPException, Request

DEFAULT_MAX_CONCURRENT_UPLOADS = 2
DEFAULT_UPLOAD_RECEIVE_TIMEOUT_SECONDS = 120.0
UPLOAD_CAPACITY_ERROR_CODE = "UPLOAD_CAPACITY_EXCEEDED"


def configure_upload_admission(app: FastAPI) -> None:
    """Read capacity and receipt deadline when constructing each service worker."""
    configured = os.getenv("TRAC_MAX_CONCURRENT_UPLOADS", str(DEFAULT_MAX_CONCURRENT_UPLOADS))
    try:
        capacity = int(configured)
    except ValueError:
        raise ValueError("TRAC_MAX_CONCURRENT_UPLOADS must be a positive integer") from None
    if capacity < 1:
        raise ValueError("TRAC_MAX_CONCURRENT_UPLOADS must be a positive integer")
    configured_timeout = os.getenv("TRAC_UPLOAD_RECEIVE_TIMEOUT_SECONDS", str(DEFAULT_UPLOAD_RECEIVE_TIMEOUT_SECONDS))
    try:
        receive_timeout = float(configured_timeout)
    except ValueError:
        raise ValueError("TRAC_UPLOAD_RECEIVE_TIMEOUT_SECONDS must be a positive finite number") from None
    if not math.isfinite(receive_timeout) or receive_timeout <= 0:
        raise ValueError("TRAC_UPLOAD_RECEIVE_TIMEOUT_SECONDS must be a positive finite number")
    app.state.sample_upload_slots = BoundedSemaphore(capacity)
    app.state.upload_receive_timeout_seconds = receive_timeout


def upload_capacity_error() -> HTTPException:
    return HTTPException(
        status_code=503,
        detail={
            "code": UPLOAD_CAPACITY_ERROR_CODE,
            "message": "Upload capacity is full. Retry after an active upload finishes.",
        },
        headers={"Retry-After": "1", "Cache-Control": "no-store"},
    )


def upload_receive_timeout_error(close_connection: bool = False) -> HTTPException:
    headers = {"Cache-Control": "no-store"}
    if close_connection:
        headers["Connection"] = "close"
    return HTTPException(
        status_code=408,
        detail={
            "code": "UPLOAD_RECEIVE_TIMEOUT",
            "message": "Upload receipt deadline exceeded. Send the complete upload within the configured time limit.",
        },
        headers=headers,
    )


@contextmanager
def reserve_upload_slot(request: Request):
    """Reserve immediately; hold capacity through parsing and handler cleanup."""
    slots = request.app.state.sample_upload_slots
    if not slots.acquire(blocking=False):
        raise upload_capacity_error()
    try:
        yield
    finally:
        slots.release()
