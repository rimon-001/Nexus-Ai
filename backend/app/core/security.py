import os
import secrets
from fastapi import HTTPException, Security, status
from fastapi.security import APIKeyHeader

api_key_header = APIKeyHeader(name="X-NEXUS-KEY", auto_error=False)


async def verify_api_key(api_key: str | None = Security(api_key_header)) -> None:
    expected = os.getenv("NEXUS_API_KEY", "").strip()
    if not expected:
        return  # Auth disabled when NEXUS_API_KEY is unset (e.g. local tests)

    if not api_key or not secrets.compare_digest(api_key.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-NEXUS-KEY header.",
        )
