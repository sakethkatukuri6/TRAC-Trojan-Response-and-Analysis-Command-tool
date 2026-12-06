"""M1 Ingestion Intake & Vault Service (FastAPI).

Exposes:
- POST /samples (intake capped at the contract's size limit, with filename
  sanitization and dedup)
- GET /samples/{vault_id} (Download decrypted bytes for authorized modules)
- GET /samples/{vault_id}/metadata (Get sample metadata)
- GET /health (Liveness)
"""
from __future__ import annotations

from uuid import UUID
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse

from m1_ingestion.vault import MAX_FILE_SIZE, SampleVault
from m1_ingestion.admission import configure_upload_admission
from m1_ingestion.auth import require_sample_access
from m1_ingestion.uploads import SampleUpload, receive_sample_upload, sample_upload_openapi
from m7_core.contract.loader import get_platform_version

app = FastAPI(title="M1 Ingestion & Sample Vault Service", version=get_platform_version())
configure_upload_admission(app)
vault = SampleVault()


HTTP_413 = getattr(status, "HTTP_413_CONTENT_TOO_LARGE", getattr(status, "HTTP_413_REQUEST_ENTITY_TOO_LARGE", 413))
HTTP_422 = getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", getattr(status, "HTTP_422_UNPROCESSABLE_ENTITY", 422))


@app.middleware("http")
async def prevent_sample_response_caching(request: Request, call_next):
    response = await call_next(request)
    if request.url.path == "/samples" or request.url.path.startswith("/samples/"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.get("/health")
def health_check():
    return {"status": "ok", "service": "m1_ingestion"}


@app.post("/samples", openapi_extra=sample_upload_openapi(include_submitter=True))
def upload_sample(
    identity: dict = Depends(require_sample_access("upload")),
    upload: SampleUpload = Depends(receive_sample_upload),
):
    """Intake sample: enforces the contract size cap, sanitizes the filename,
    then stores the payload encrypted and defanged.
    """
    try:
        sample_rec, event_rec, is_duplicate = vault.ingest(
            data=upload.data.getvalue(),
            original_name=upload.filename,
            submitter=upload.submitter,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        )

    resp_data = {
        "analysis_id": event_rec["analysis_id"],
        "vault_id": sample_rec["vault_id"],
        "duplicate": is_duplicate,
        "sample": sample_rec,
    }
    if is_duplicate:
        resp_data["duplicate_of"] = sample_rec.get("duplicate_of")
        return JSONResponse(status_code=status.HTTP_200_OK, content=resp_data)

    return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content=resp_data)


@app.get("/samples/{vault_id}")
def download_sample(vault_id: UUID, identity: dict = Depends(require_sample_access("download"))):
    """Retrieve and decrypt original sample bytes."""
    try:
        data = vault.retrieve(str(vault_id))
        return Response(content=data, media_type="application/octet-stream", headers={"Content-Disposition": "attachment"})
    except FileNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sample not found")


@app.get("/samples/{vault_id}/metadata")
def get_sample_metadata(vault_id: UUID, identity: dict = Depends(require_sample_access("metadata"))):
    """Get metadata for a sample in the vault."""
    meta = vault.get_metadata_by_vault_id(str(vault_id))
    if not meta:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sample not found")
    return {"sample": meta}

