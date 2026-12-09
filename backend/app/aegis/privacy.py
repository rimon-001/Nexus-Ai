"""Three-tier privacy and durable consent enforcement for Aegis v0.6.

Modes:
- deterministic_local (default): zero external network egress.
- local_ai: local inference endpoint only; fails closed if unconfigured/unavailable
  (never silently falls back to cloud).
- opt_in_cloud_ai: requires BOTH project.cloud_ai_enabled == True AND explicit
  per-audit cloud_ai_consent == True. Persists an immutable AuditConsentRecord
  durably BEFORE invoking any cloud transport callback, and sends only redacted text.
"""
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from sqlalchemy.ext.asyncio import AsyncSession

from app.aegis.redactor import RedactionError, secret_redactor
from app.db.models.aegis import AuditConsentRecord, EngineeringProject
from app.schemas.aegis import AnalysisMode


class PrivacyPolicyError(PermissionError):
    def __init__(self, code: str, message: str, status_code: int = 403) -> None:
        self.code = code
        self.status_code = status_code
        super().__init__(message)


@dataclass(frozen=True)
class CloudConsentRequest:
    cloud_ai_consent: bool = False
    provider: str | None = None
    model: str | None = None
    data_scope: str = "redacted_snippets_only"


class AegisPrivacyGate:
    """Enforces local-only, local-AI fail-closed, and opt-in cloud dual-consent rules."""

    def __init__(self, *, local_ai_endpoint: str | None = None) -> None:
        self._local_ai_endpoint = (local_ai_endpoint or "").strip() or None

    async def execute_analysis_call(
        self,
        *,
        mode: AnalysisMode,
        project: EngineeringProject,
        session_id: str,
        user_id: str,
        raw_excerpt: str,
        db: AsyncSession,
        consent: CloudConsentRequest | None = None,
        local_ai_transport: Callable[[str, str], Awaitable[dict[str, Any]]] | None = None,
        cloud_ai_transport: Callable[[str, str, str | None], Awaitable[dict[str, Any]]] | None = None,
    ) -> dict[str, Any]:
        # 1. Deterministic local mode: strictly zero network calls
        if mode == AnalysisMode.DETERMINISTIC_LOCAL:
            redacted = secret_redactor.redact(raw_excerpt)
            return {
                "mode": mode.value,
                "network_called": False,
                "redacted_count": redacted.redacted_count,
                "payload_excerpt": redacted.text,
            }

        # 2. Local AI mode: only configured local endpoint; fail closed, NEVER fall back to cloud
        if mode == AnalysisMode.LOCAL_AI:
            if not self._local_ai_endpoint or local_ai_transport is None:
                raise PrivacyPolicyError(
                    "LOCAL_AI_UNAVAILABLE",
                    "Local AI endpoint is not configured or unavailable; refusing cloud fallback.",
                    status_code=503,
                )
            try:
                redacted = secret_redactor.redact(raw_excerpt)
            except RedactionError as exc:
                raise PrivacyPolicyError("REDACTION_REQUIRED", str(exc), status_code=500) from None
            try:
                result = await local_ai_transport(self._local_ai_endpoint, redacted.text)
            except Exception:
                raise PrivacyPolicyError(
                    "LOCAL_AI_UNAVAILABLE",
                    "Local AI call failed; refusing silent cloud fallback.",
                    status_code=503,
                ) from None
            return {
                "mode": mode.value,
                "endpoint": self._local_ai_endpoint,
                "redacted_count": redacted.redacted_count,
                "result": result,
            }

        # 3. Opt-in cloud AI mode: dual consent + mandatory redaction + durable consent BEFORE transmission
        if mode == AnalysisMode.OPT_IN_CLOUD_AI:
            if not bool(project.cloud_ai_enabled):
                raise PrivacyPolicyError(
                    "CLOUD_AI_DISABLED_FOR_PROJECT",
                    "Cloud AI analysis is disabled for this project.",
                    status_code=403,
                )
            if consent is None or not consent.cloud_ai_consent:
                raise PrivacyPolicyError(
                    "CLOUD_CONSENT_REQUIRED",
                    "Explicit per-audit cloud_ai_consent=true is required for cloud AI analysis.",
                    status_code=403,
                )
            provider = (consent.provider or "").strip()
            if not provider:
                raise PrivacyPolicyError(
                    "CLOUD_PROVIDER_REQUIRED",
                    "An explicit cloud provider must be specified with consent.",
                    status_code=400,
                )
            if cloud_ai_transport is None:
                raise PrivacyPolicyError(
                    "CLOUD_TRANSPORT_UNAVAILABLE",
                    "Cloud AI transport is not configured.",
                    status_code=503,
                )

            try:
                redacted = secret_redactor.redact(raw_excerpt)
            except RedactionError as exc:
                raise PrivacyPolicyError("REDACTION_REQUIRED", str(exc), status_code=500) from None

            payload_bytes = len(redacted.text.encode("utf-8"))
            record = AuditConsentRecord(
                user_id=user_id,
                project_id=project.id,
                session_id=session_id,
                analysis_mode=mode.value,
                provider=provider,
                model=consent.model,
                data_scope=consent.data_scope,
                redacted_items_count=redacted.redacted_count,
                bytes_transmitted=payload_bytes,
            )
            try:
                db.add(record)
                await db.commit()
            except Exception:
                await db.rollback()
                raise PrivacyPolicyError(
                    "CONSENT_PERSISTENCE_FAILED",
                    "Failed to durably persist audit consent; cloud transmission aborted.",
                    status_code=500,
                ) from None

            result = await cloud_ai_transport(provider, redacted.text, consent.model)
            return {
                "mode": mode.value,
                "provider": provider,
                "consent_record_id": record.id,
                "redacted_count": redacted.redacted_count,
                "bytes_transmitted": payload_bytes,
                "result": result,
            }

        raise PrivacyPolicyError("UNSUPPORTED_ANALYSIS_MODE", f"Unsupported analysis mode: {mode}", status_code=400)
