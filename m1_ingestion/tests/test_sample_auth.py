"""Authentication at M1's HTTP boundary, including pre-body/pre-vault rejection."""
from datetime import datetime, timedelta, timezone
import io
from types import SimpleNamespace

import httpx
from jose import jwt
import pytest
from fastapi.testclient import TestClient

import m1_ingestion.app as m1
from m1_ingestion.vault import SampleVault
from m7_core.api import auth

RAW_SAMPLE = b"TRAC-SAMPLE-AUTH-REGRESSION-BENIGN-DATA"


@pytest.fixture
def service(tmp_path, monkeypatch):
    monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
    vault = SampleVault(storage_dir=tmp_path / "vault")
    monkeypatch.setattr(m1, "vault", vault)
    sample, _, _ = vault.ingest(RAW_SAMPLE, "auth-probe.bin")
    with TestClient(m1.app) as client:
        yield SimpleNamespace(client=client, vault=vault, sample=sample)


def call_endpoint(service, operation, headers=None, vault_id=None):
    if operation == "upload":
        return service.client.post(
            "/samples", files={"file": ("probe.bin", io.BytesIO(RAW_SAMPLE))}, headers=headers,
        )
    suffix = "/metadata" if operation == "metadata" else ""
    return service.client.get(f"/samples/{vault_id or service.sample['vault_id']}{suffix}", headers=headers)


def invalid_authorization(case):
    now = datetime.now(timezone.utc)
    claims = {"sub": "sample_analyst", "role": "analyst", "type": "user", "exp": now + timedelta(minutes=5)}
    key = auth.USER_SECRET
    if case == "missing":
        return {}
    if case == "basic":
        return {"Authorization": "Basic dGVzdDp0ZXN0"}
    if case == "malformed":
        return {"Authorization": "Bearer not-a-jwt"}
    if case == "expired":
        claims["exp"] = now - timedelta(minutes=5)
    elif case == "wrong_signature":
        key = "untrusted-sample-test-key"
    elif case == "missing_expiry":
        claims.pop("exp")
    elif case == "missing_subject":
        claims.pop("sub")
    elif case == "empty_subject":
        claims["sub"] = ""
    elif case == "invalid_subject":
        claims["sub"] = ["sample_user"]
    elif case == "null_expiry":
        claims["exp"] = None
    elif case == "missing_role":
        claims.pop("role")
    elif case == "role_list":
        claims["role"] = ["analyst"]
    elif case == "role_object":
        claims["role"] = {"admin": True}
    elif case == "missing_type":
        claims.pop("type")
    elif case == "wrong_token_type":
        claims["type"] = "module"
    elif case == "module_missing_expiry":
        claims = {"sub": "M7", "role": "service", "type": "module"}
        key = auth.MODULE_SECRET
    elif case == "module_wrong_role":
        claims = {"sub": "M7", "role": "admin", "type": "module", "exp": now + timedelta(minutes=5)}
        key = auth.MODULE_SECRET
    token = jwt.encode(claims, key, algorithm=auth.ALGORITHM)
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.parametrize("operation", ["upload", "download", "metadata"])
@pytest.mark.parametrize("case", [
    "missing", "basic", "malformed", "expired", "wrong_signature", "missing_expiry",
    "missing_subject", "empty_subject", "wrong_token_type", "module_missing_expiry",
    "invalid_subject", "null_expiry", "missing_role", "role_list", "role_object", "missing_type", "module_wrong_role",
])
def test_missing_or_invalid_credentials_cannot_access_samples(service, operation, case):
    response = call_endpoint(service, operation, invalid_authorization(case))
    assert response.status_code == 401, response.text
    assert RAW_SAMPLE.decode() not in response.text


@pytest.mark.parametrize("operation", ["upload", "download", "metadata"])
@pytest.mark.parametrize("role", ["observer", "service", "", "ADMIN"])
def test_signed_user_tokens_still_require_an_approved_role(service, operation, role):
    token = auth.create_user_token("unprivileged_user", role)
    response = call_endpoint(service, operation, {"Authorization": f"Bearer {token}"})
    assert response.status_code == 403, response.text


@pytest.mark.parametrize("operation", ["upload", "download", "metadata"])
@pytest.mark.parametrize("role", ["analyst", "admin"])
def test_analyst_and_admin_tokens_can_use_sample_endpoints(service, operation, role):
    token = auth.create_user_token("sample_user", role)
    response = call_endpoint(service, operation, {"Authorization": f"Bearer {token}"})
    # Uploading the seeded sample is a real deduplication, not a stubbed response.
    assert response.status_code == 200, response.text
    if operation == "download":
        assert response.content == RAW_SAMPLE
    else:
        assert response.json()["sample"]["sha256"] == service.sample["sha256"]


@pytest.mark.parametrize("operation,module,allowed", [
    ("upload", "M1", True), ("upload", "M7", True),
    ("upload", "M2", False), ("upload", "M6", False), ("upload", "M8", False),
    ("download", "M1", True), ("download", "M2", True), ("download", "M3", True),
    ("download", "M4", True), ("download", "M5", True), ("download", "M7", True),
    ("download", "M6", False), ("download", "M8", False),
    *[("metadata", f"M{number}", True) for number in range(1, 9)],
    ("upload", "M9", False), ("download", "M9", False), ("metadata", "M9", False),
])
def test_module_tokens_are_scoped_to_sample_operations(service, operation, module, allowed):
    token = auth.create_module_token(module)
    response = call_endpoint(service, operation, {"Authorization": f"Bearer {token}"})
    assert response.status_code == (200 if allowed else 403), response.text
    if allowed and operation == "download":
        assert response.content == RAW_SAMPLE


@pytest.mark.asyncio
@pytest.mark.parametrize("headers,status_code", [({}, 401), ({"role": "observer"}, 403)])
async def test_rejected_upload_does_not_consume_any_request_body(service, headers, status_code):
    if "role" in headers:
        token = auth.create_user_token("observer", headers["role"])
        headers = {"Authorization": f"Bearer {token}"}
    reads = []

    async def body():
        reads.append(True)
        yield b"a body that must never be consumed"

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=m1.app), base_url="http://m1") as client:
        response = await client.post(
            "/samples", content=body(), headers={"Content-Type": "multipart/form-data; boundary=not-read", **headers},
        )
    assert response.status_code == status_code
    assert reads == []
    assert len(list(service.vault.storage_dir.glob("*.vault"))) == 1


@pytest.mark.parametrize("operation,method", [("download", "retrieve"), ("metadata", "get_metadata_by_vault_id")])
def test_rejected_read_does_not_touch_the_vault(service, monkeypatch, operation, method):
    def forbidden(*args, **kwargs):
        raise AssertionError("An unauthenticated request reached the vault")

    monkeypatch.setattr(service.vault, method, forbidden)
    assert call_endpoint(service, operation).status_code == 401


@pytest.mark.parametrize("operation", ["download", "metadata"])
def test_unknown_sample_is_hidden_until_caller_authenticates(service, operation):
    unknown = "00000000-0000-4000-8000-000000000000"
    assert call_endpoint(service, operation, vault_id=unknown).status_code == 401
    token = auth.create_module_token("M7")
    response = call_endpoint(service, operation, {"Authorization": f"Bearer {token}"}, vault_id=unknown)
    assert response.status_code == 404


@pytest.mark.parametrize("operation", ["upload", "download", "metadata"])
def test_private_responses_are_not_cacheable(service, operation):
    denied = call_endpoint(service, operation)
    assert denied.status_code == 401
    assert denied.headers.get("cache-control") == "no-store"
    assert denied.headers.get("www-authenticate") == "Bearer"
    token = auth.create_module_token("M7")
    allowed = call_endpoint(service, operation, {"Authorization": f"Bearer {token}"})
    assert allowed.status_code == 200
    assert allowed.headers.get("cache-control") == "no-store"
    if operation == "download":
        assert allowed.headers.get("content-disposition") == "attachment"
        assert allowed.headers.get("x-content-type-options") == "nosniff"


def test_health_probe_remains_public(service):
    assert service.client.get("/health").status_code == 200


def test_m1_openapi_advertises_bearer_security(service):
    schema = service.client.get("/openapi.json").json()
    for path, method in (("/samples", "post"), ("/samples/{vault_id}", "get"), ("/samples/{vault_id}/metadata", "get")):
        assert schema["paths"][path][method].get("security"), path


@pytest.mark.parametrize("operation", ["download", "metadata"])
def test_vault_identifiers_are_validated_before_path_or_metadata_access(service, operation, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Invalid vault identifier reached the vault")

    monkeypatch.setattr(service.vault, "retrieve", forbidden)
    monkeypatch.setattr(service.vault, "get_metadata_by_vault_id", forbidden)
    token = auth.create_module_token("M7")
    response = call_endpoint(service, operation, {"Authorization": f"Bearer {token}"}, vault_id="..%5Coutside")
    assert response.status_code == 422
