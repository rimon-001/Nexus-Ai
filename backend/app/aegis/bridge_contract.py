"""Read-only RPC contract and signed capability token validator for the future Local Repository Bridge.

Strictly read-only: only list_files, read_file, and get_source_revision are defined.
No write, shell, process, terminal, or arbitrary path endpoints are permitted.
"""
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from typing import Literal
import uuid
from pydantic import BaseModel, ConfigDict, Field

BRIDGE_AUDIENCE = "nexus-local-bridge"
ALLOWED_BRIDGE_OPERATIONS: frozenset[str] = frozenset(
    {"list_files", "read_file", "get_source_revision"}
)


class BridgeAuthError(PermissionError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class BridgeCapabilityTokenClaims(BaseModel):
    model_config = ConfigDict(extra="forbid")

    jti: str = Field(default_factory=lambda: str(uuid.uuid4()))
    aud: str = BRIDGE_AUDIENCE
    user_id: str
    project_id: str
    root_digest: str
    allowed_operations: tuple[Literal["list_files", "read_file", "get_source_revision"], ...] = (
        "list_files",
        "read_file",
        "get_source_revision",
    )
    read_only: Literal[True] = True
    issued_at: datetime
    expires_at: datetime


class BridgeReadFileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_id: str
    relative_path: str = Field(min_length=1, max_length=1024)
    max_bytes: int = Field(default=262_144, ge=1, le=262_144)


class BridgeReadFileResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    relative_path: str
    content: str
    size_bytes: int
    redacted_locally: bool = True


def mint_bridge_capability_token(
    *,
    signing_secret: str,
    user_id: str,
    project_id: str,
    root_path: str,
    allowed_operations: tuple[Literal["list_files", "read_file", "get_source_revision"], ...] = (
        "list_files",
        "read_file",
        "get_source_revision",
    ),
    ttl_seconds: int = 300,
    audience: str = BRIDGE_AUDIENCE,
) -> str:
    if not signing_secret:
        raise BridgeAuthError("BRIDGE_SECRET_MISSING", "Bridge signing secret is required.")
    now = datetime.now(timezone.utc)
    claims = BridgeCapabilityTokenClaims(
        aud=audience,
        user_id=user_id,
        project_id=project_id,
        root_digest=hashlib.sha256(root_path.encode("utf-8")).hexdigest(),
        allowed_operations=allowed_operations,
        issued_at=now,
        expires_at=now + timedelta(seconds=ttl_seconds),
    )
    payload_bytes = claims.model_dump_json().encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(payload_bytes).decode("ascii")
    sig = hmac.new(signing_secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{sig}"


class BridgeTokenVerifier:
    """Validates signed, short-lived, project/audience-scoped read-only capability tokens."""

    def __init__(self, signing_secret: str, *, expected_audience: str = BRIDGE_AUDIENCE) -> None:
        self._secret = signing_secret
        self._expected_audience = expected_audience
        self._seen_jtis: set[str] = set()

    def verify(
        self,
        token: str,
        *,
        expected_project_id: str,
        operation: str,
        consume_replay_nonce: bool = False,
    ) -> BridgeCapabilityTokenClaims:
        if operation not in ALLOWED_BRIDGE_OPERATIONS:
            raise BridgeAuthError("UNSUPPORTED_RPC_OPERATION", f"Unsupported bridge operation: {operation}")
        if not token or "." not in token:
            raise BridgeAuthError("INVALID_TOKEN_FORMAT", "Malformed bridge capability token.")

        payload_b64, supplied_sig = token.rsplit(".", 1)
        expected_sig = hmac.new(
            self._secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(supplied_sig, expected_sig):
            raise BridgeAuthError("INVALID_TOKEN_SIGNATURE", "Bridge token signature verification failed.")

        try:
            raw = base64.urlsafe_b64decode(payload_b64.encode("ascii"))
            claims = BridgeCapabilityTokenClaims.model_validate(json.loads(raw.decode("utf-8")))
        except Exception as exc:
            raise BridgeAuthError("INVALID_TOKEN_CLAIMS", "Bridge token claims are invalid.") from exc

        now = datetime.now(timezone.utc)
        if claims.expires_at <= now:
            raise BridgeAuthError("TOKEN_EXPIRED", "Bridge capability token has expired.")
        if claims.aud != self._expected_audience:
            raise BridgeAuthError("INVALID_TOKEN_AUDIENCE", "Bridge token audience mismatch.")
        if claims.project_id != expected_project_id:
            raise BridgeAuthError("PROJECT_SCOPE_MISMATCH", "Bridge token is not scoped to this project.")
        if operation not in claims.allowed_operations:
            raise BridgeAuthError("OPERATION_NOT_PERMITTED", "Bridge token does not authorize this operation.")
        if consume_replay_nonce:
            if claims.jti in self._seen_jtis:
                raise BridgeAuthError("TOKEN_REPLAYED", "Bridge capability token replay detected.")
            self._seen_jtis.add(claims.jti)
        return claims
