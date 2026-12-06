"""Real M7-to-M1 authentication and fail-closed proxy permissions."""
import hashlib
from datetime import timedelta
from types import SimpleNamespace

import httpx
from jose import jwt
import pytest
from fastapi.testclient import TestClient

import m1_ingestion.app as m1
from m1_ingestion.vault import SampleVault
from m7_core.api import auth
from m7_core.api.app import create_app

REAL_ASYNC_CLIENT = httpx.AsyncClient
PAYLOAD = b"TRAC-AUTHENTICATED-PROXY-BENIGN-SAMPLE"


@pytest.fixture
def gateway(tmp_path, monkeypatch):
    monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
    vault = SampleVault(storage_dir=tmp_path / "vault")
    monkeypatch.setattr(m1, "vault", vault)
    monkeypatch.setenv("M1_INTAKE_URL", "http://local-m1")
    forwarded_identities = []

    async def inspect_identity(request):
        token = request.headers["Authorization"].removeprefix("Bearer ")
        claims = jwt.decode(token, auth.MODULE_SECRET, algorithms=[auth.ALGORITHM])
        forwarded_identities.append((claims["sub"], claims["type"], claims["role"]))

    def local_m1_client(*args, **kwargs):
        kwargs["transport"] = httpx.ASGITransport(app=m1.app)
        kwargs["event_hooks"] = {"request": [inspect_identity]}
        return REAL_ASYNC_CLIENT(*args, **kwargs)

    # Only the HTTP transport changes. M7's permissions, multipart sender,
    # signed service token, M1 authorization, and encrypted vault all run.
    monkeypatch.setattr(httpx, "AsyncClient", local_m1_client)
    app = create_app()
    with TestClient(app) as client:
        yield SimpleNamespace(app=app, client=client, vault=vault, forwarded=forwarded_identities)


@pytest.mark.parametrize("kind,identity", [("user", "analyst"), ("user", "admin"), ("module", "M1"), ("module", "M7")])
def test_authorized_proxy_upload_uses_m7_service_identity_and_preserves_dedup(gateway, kind, identity):
    token = auth.create_user_token("proxy_user", identity) if kind == "user" else auth.create_module_token(identity)
    headers = {"Authorization": f"Bearer {token}"}
    first = gateway.client.post("/api/v1/samples", files={"file": ("benign.bin", PAYLOAD)}, headers=headers)
    assert first.status_code == 202, first.text
    vault_id = first.json()["vault_id"]
    assert gateway.vault.retrieve(vault_id) == PAYLOAD
    assert gateway.vault.get_metadata_by_vault_id(vault_id)["sha256"] == hashlib.sha256(PAYLOAD).hexdigest()

    duplicate = gateway.client.post("/api/v1/samples", files={"file": ("again.bin", PAYLOAD)}, headers=headers)
    assert duplicate.status_code == 200, duplicate.text
    assert duplicate.json()["duplicate"] is True
    assert duplicate.json()["vault_id"] == vault_id
    assert gateway.forwarded == [("M7", "module", "service")] * 2
    assert len(list(gateway.vault.storage_dir.glob("*.vault"))) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,identity,status_code", [
    ("missing", "", 401), ("malformed", "", 401), ("expired", "", 401),
    ("user", "observer", 403), ("module", "M2", 403), ("module", "M6", 403),
    ("module", "M8", 403), ("module", "M9", 403),
])
async def test_proxy_cannot_bypass_upload_permissions_or_read_a_rejected_body(gateway, kind, identity, status_code):
    headers = {"Content-Type": "multipart/form-data; boundary=unread"}
    if kind == "user":
        token = auth.create_user_token("proxy_user", identity)
    elif kind == "module":
        token = auth.create_module_token(identity)
    elif kind == "expired":
        token = auth.create_jwt_token(
            {"sub": "proxy_user", "type": "user", "role": "analyst"},
            auth.USER_SECRET, expires_delta=timedelta(minutes=-5),
        )
    else:
        token = "invalid-proxy-token"
    if kind != "missing":
        headers["Authorization"] = f"Bearer {token}"
    reads = []

    async def body():
        reads.append(True)
        yield PAYLOAD

    async with REAL_ASYNC_CLIENT(transport=httpx.ASGITransport(app=gateway.app), base_url="http://m7") as client:
        response = await client.post("/api/v1/samples", content=body(), headers=headers)
    assert response.status_code == status_code, response.text
    assert reads == []
    assert gateway.forwarded == []
    assert not list(gateway.vault.storage_dir.glob("*.vault"))


@pytest.mark.parametrize("upstream_status", [401, 403])
def test_upstream_authentication_failure_is_actionable_and_does_not_echo_credentials(client, analyst_token, monkeypatch, upstream_status):
    monkeypatch.setenv("M1_INTAKE_URL", "http://local-m1")

    def rejected(request):
        return httpx.Response(upstream_status, text="debug secret=must-never-escape token=private-test-token")

    def rejecting_m1_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(rejected)
        return REAL_ASYNC_CLIENT(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", rejecting_m1_client)
    response = client.post(
        "/api/v1/samples", files={"file": ("benign.bin", PAYLOAD)},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert response.status_code == 502
    assert response.json()["detail"]["code"] == "M1_INTAKE_AUTH_FAILED"
    assert "signing configuration" in response.json()["detail"]["message"]
    assert "must-never-escape" not in response.text
    assert "private-test-token" not in response.text


@pytest.mark.parametrize("upstream_body", ["maintenance-private-detail", "[]", '{"detail":"maintenance-private-detail"}'])
def test_unavailable_m1_returns_retryable_service_error_without_echoing_its_body(client, analyst_token, monkeypatch, upstream_body):
    monkeypatch.setenv("M1_INTAKE_URL", "http://local-m1")

    def unavailable_m1_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(lambda request: httpx.Response(503, text=upstream_body))
        return REAL_ASYNC_CLIENT(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", unavailable_m1_client)
    response = client.post(
        "/api/v1/samples", files={"file": ("benign.bin", PAYLOAD)},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "M1_INTAKE_UNAVAILABLE"
    assert response.headers["Retry-After"] == "1"
    assert "maintenance-private-detail" not in response.text
