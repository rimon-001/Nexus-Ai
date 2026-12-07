import secrets
from fastapi import HTTPException, Security, status
from fastapi.security import APIKeyHeader

from app.core.config import settings

api_key_header = APIKeyHeader(name="X-NEXUS-KEY", auto_error=False)


async def verify_api_key(api_key: str | None = Security(api_key_header)) -> None:
    if settings.is_test_auth_bypass_enabled:
        return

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
