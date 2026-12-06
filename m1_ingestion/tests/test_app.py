import io
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
import m1_ingestion.app as app_mod
from m1_ingestion.app import download_sample, get_sample_metadata, health_check
from m1_ingestion.vault import SampleVault


@pytest.fixture(autouse=True)
def isolated_vault(tmp_path):
    orig_vault = app_mod.vault
    app_mod.vault = SampleVault(storage_dir=tmp_path)
    yield
    app_mod.vault = orig_vault


def test_health_endpoint():
    res = health_check()
    assert res == {"status": "ok", "service": "m1_ingestion"}


def test_upload_new_sample_accepted_202():
    file_bytes = b"MZ\x90\x00APIUploadTestPayload1"
    with TestClient(app_mod.app) as client:
        resp = client.post("/samples", files={"file": ("malware_sample.exe", file_bytes)}, data={"submitter": "analyst2"})
    assert resp.status_code == 202
    data = resp.json()

    assert data["duplicate"] is False
    assert "analysis_id" in data
    assert "vault_id" in data
    assert data["sample"]["original_name"] == "malware_sample.exe"
    assert data["sample"]["file_type"] == "pe"
    assert data["sample"]["stored_defanged"] is True
    assert data["sample"]["stored_encrypted"] is True

    # Test downloading sample back
    dl_resp = download_sample(data["vault_id"])
    assert dl_resp.body == file_bytes


def test_upload_duplicate_sample_ok_200():
    file_bytes = b"MZ\x90\x00APIDuplicatePayload2"
    with TestClient(app_mod.app) as client:
        r1 = client.post("/samples", files={"file": ("sample_first.exe", file_bytes)})
        assert r1.status_code == 202
        vid1 = r1.json()["vault_id"]
        # Second upload with identical bytes
        r2 = client.post("/samples", files={"file": ("sample_second.exe", file_bytes)})
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["duplicate"] is True
    assert d2["vault_id"] == vid1
    assert d2["duplicate_of"] == vid1


def test_upload_without_submitter_records_no_name():
    """An intake that was not told who submitted must not invent an analyst."""
    with TestClient(app_mod.app) as client:
        res = client.post(
            "/samples",
            files={"file": ("unattributed.exe", io.BytesIO(b"MZ\x90\x00NoSubmitterPayload"), "application/octet-stream")},
        )
    assert res.status_code == 202
    assert "submitter" not in res.json()["sample"]


def test_upload_with_submitter_records_that_name():
    with TestClient(app_mod.app) as client:
        res = client.post(
            "/samples",
            files={"file": ("attributed.exe", io.BytesIO(b"MZ\x90\x00SubmitterPayload"), "application/octet-stream")},
            data={"submitter": "analyst9"},
        )
    assert res.status_code == 202
    assert res.json()["sample"]["submitter"] == "analyst9"


def test_upload_empty_file_unprocessable_422():
    with TestClient(app_mod.app) as client:
        response = client.post("/samples", files={"file": ("empty.exe", b"")})
    assert response.status_code == 422


def test_download_not_found_404():
    with pytest.raises(HTTPException) as exc_info:
        download_sample("00000000-0000-0000-0000-000000000000")
    assert exc_info.value.status_code == 404
