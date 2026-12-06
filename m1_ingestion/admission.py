"""Immediate, per-service upload admission without an in-memory wait queue."""
from contextlib import contextmanager
import os
from threading import BoundedSemaphore

from fastapi import FastAPI, HTTPException, Request

DEFAULT_MAX_CONCURRENT_UPLOADS = 2
UPLOAD_CAPACITY_ERROR_CODE = "UPLOAD_CAPACITY_EXCEEDED"


def configure_upload_admission(app: FastAPI) -> None:
    """Read capacity once when constructing each service application/worker."""
    configured = os.getenv("TRAC_MAX_CONCURRENT_UPLOADS", str(DEFAULT_MAX_CONCURRENT_UPLOADS))
    try:
        capacity = int(configured)
    except ValueError:
        raise ValueError("TRAC_MAX_CONCURRENT_UPLOADS must be a positive integer") from None
    if capacity < 1:
        raise ValueError("TRAC_MAX_CONCURRENT_UPLOADS must be a positive integer")
    app.state.sample_upload_slots = BoundedSemaphore(capacity)


def upload_capacity_error() -> HTTPException:
    return HTTPException(
        status_code=503,
        detail={
            "code": UPLOAD_CAPACITY_ERROR_CODE,
            "message": "Upload capacity is full. Retry after an active upload finishes.",
        },
        headers={"Retry-After": "1", "Cache-Control": "no-store"},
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
