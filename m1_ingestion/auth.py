"""Sample endpoint permissions using the platform's existing signed JWTs.

M1 and M7 must share MODULE_SECRET/USER_SECRET. No public token issuer or
module-name header is trusted; M7 provisions the tokens used by callers.
"""
from __future__ import annotations

from typing import Optional

from fastapi import Depends, HTTPException, Security
from fastapi.security import HTTPAuthorizationCredentials
from jose import JWTError, jwt

from m7_core.api import auth as platform_auth

USER_ROLES = frozenset({"analyst", "admin"})
MODULE_PERMISSIONS = {
    "upload": frozenset({"M1", "M7"}),
    "download": frozenset({"M1", "M2", "M3", "M4", "M5", "M7"}),
    "metadata": frozenset({"M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8"}),
}


def _authenticated_sample_identity(
    credentials: Optional[HTTPAuthorizationCredentials] = Security(platform_auth.security_bearer),
) -> dict:
    if credentials and credentials.credentials:
        for kind, key in (("user", platform_auth.USER_SECRET), ("module", platform_auth.MODULE_SECRET)):
            try:
                claims = jwt.decode(
                    credentials.credentials, key, algorithms=[platform_auth.ALGORITHM],
                    options={"require_exp": True, "require_sub": True},
                )
            except (JWTError, TypeError, ValueError, OverflowError):
                continue
            subject = claims.get("sub")
            if claims.get("type") != kind or not isinstance(subject, str) or not subject.strip():
                continue
            role = claims.get("role")
            if not isinstance(role, str):
                continue
            if kind == "module" and role != "service":
                continue
            return {"type": kind, "identity": subject, "role": role}
    raise HTTPException(
        status_code=401, detail="A valid, unexpired sample bearer token is required",
        headers={"WWW-Authenticate": "Bearer"},
    )


def require_sample_access(operation: str):
    """Authorize an operation before reading request bytes or touching the vault."""
    if operation not in MODULE_PERMISSIONS:
        raise ValueError(f"Unknown sample operation: {operation}")

    def authorize(identity: dict = Depends(_authenticated_sample_identity)) -> dict:
        if identity["type"] == "user" and identity.get("role") in USER_ROLES:
            return identity
        if identity["type"] == "module" and identity["identity"] in MODULE_PERMISSIONS[operation]:
            return identity
        raise HTTPException(403, f"Sample {operation} is not permitted for this identity")

    return authorize
