import secrets
from dataclasses import dataclass
from fastapi import HTTPException, Security, status
from fastapi.security import APIKeyHeader

from app.core.config import settings
from app.db.models.identity import DEFAULT_LOCAL_DEVICE_ID, DEFAULT_LOCAL_USER_ID

api_key_header = APIKeyHeader(name="X-NEXUS-KEY", auto_error=False)


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    user_id: str
    device_id: str | None = None
    auth_method: str = "api_key"


async def get_current_principal(
    api_key: str | None = Security(api_key_header),
) -> AuthenticatedPrincipal:
    if settings.is_test_auth_bypass_enabled:
        return AuthenticatedPrincipal(
            user_id=DEFAULT_LOCAL_USER_ID,
            device_id=DEFAULT_LOCAL_DEVICE_ID,
            auth_method="test_bypass",
        )

    expected = settings.nexus_api_key.strip()
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "code": "AUTH_NOT_CONFIGURED",
                "message": "Server authentication is not configured.",
            },
        )

    if not api_key or not secrets.compare_digest(
        api_key.encode("utf-8"), expected.encode("utf-8")
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "UNAUTHORIZED",
                "message": "Invalid or missing authentication credentials.",
            },
        )

    return AuthenticatedPrincipal(
        user_id=DEFAULT_LOCAL_USER_ID,
        device_id=DEFAULT_LOCAL_DEVICE_ID,
        auth_method="api_key",
    )


async def verify_api_key(
    api_key: str | None = Security(api_key_header),
) -> AuthenticatedPrincipal:
    return await get_current_principal(api_key)
