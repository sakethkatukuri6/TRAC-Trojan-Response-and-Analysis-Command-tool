"""Analyses and Samples router enforcing declared bearerAuth security and M1 intake ownership."""
from __future__ import annotations

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session
from m1_ingestion.vault import MAX_FILE_SIZE
from m1_ingestion.auth import require_sample_access
from m1_ingestion.uploads import SampleUpload, receive_sample_upload, sample_upload_openapi
from m7_core.database import get_db
from m7_core.api.auth import get_authenticated_identity
from m7_core.services.analysis_service import AnalysisService
from m7_core.services.m1_intake_client import M1IntakeClient, get_m1_intake_client

HTTP_413 = getattr(status, "HTTP_413_CONTENT_TOO_LARGE", getattr(status, "HTTP_413_REQUEST_ENTITY_TOO_LARGE", 413))

router = APIRouter(prefix="/api/v1", tags=["analyses"])


@router.post("/samples", summary="Upload a sample", openapi_extra=sample_upload_openapi())
async def upload_sample(
    response: Response,
    auth_identity: dict = Depends(require_sample_access("upload")),
    upload: SampleUpload = Depends(receive_sample_upload),
    intake_client: M1IntakeClient = Depends(get_m1_intake_client),
):
    """Upload a sample (M1 handles intake; M7 exposes it).

    Enforces M1 intake ownership and streams the proxy upload directly to M1
    while enforcing the contract's size cap. Incoming multipart bytes stay in a
    bounded RAM buffer; the HTTP client streams that buffer to M1 without a
    plaintext spool or a second request-body buffer.
    """
    if upload.size > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=HTTP_413,
            detail=f"File exceeds the {MAX_FILE_SIZE} byte upload cap"
        )

    result = await intake_client.forward_sample_upload(
        file_obj=upload.data,
        filename=upload.filename,
        content_type=upload.content_type,
        archive_password=upload.archive_password,
    )

    is_duplicate = result.get("duplicate", False)
    if is_duplicate:
        response.status_code = status.HTTP_200_OK
    else:
        response.status_code = status.HTTP_202_ACCEPTED

    return {
        "analysis_id": result["analysis_id"],
        "vault_id": result["vault_id"],
        "duplicate": is_duplicate,
    }


@router.get("/analyses", summary="List analyses")
def list_analyses(
    status: Optional[str] = Query(None),
    verdict: Optional[str] = Query(None),
    limit: int = Query(50, le=200),
    auth_identity: dict = Depends(get_authenticated_identity),
    db: Session = Depends(get_db),
):
    service = AnalysisService(db)
    return service.list_analyses(status=status, verdict=verdict, limit=limit)


@router.get("/analyses/{analysis_id}", summary="Full analysis result")
def get_analysis(
    analysis_id: str,
    auth_identity: dict = Depends(get_authenticated_identity),
    db: Session = Depends(get_db),
):
    service = AnalysisService(db)
    doc = service.get_analysis_document(analysis_id)
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis not found")
    return doc
