"""Aegis Stage B1 persistence boundary: validation, redaction, fingerprinting, atomic writes, and status history.

Security & transaction invariants:
- Specialist agents remain strictly read-only and never receive AsyncSession or DB credentials.
- Every AgentRunResult, FindingCandidate, and AgentDiagnostic is re-validated through v0.6.2's
  _SafeRedactedModel boundary to block model_construct() bypasses.
- Persistence of findings, diagnostics, counts, and final session status happens in one atomic
  transaction; on failure, the transaction is rolled back and marking the session failed uses
  a separate transaction.
- Each audit session stores immutable finding occurrences; status is per occurrence and
  false_positive decisions are never silently propagated across different fingerprints.
"""
from datetime import datetime, timezone
import hashlib
import re
from typing import Any, Mapping
from pydantic import BaseModel, ValidationError
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.aegis.agents.base import (
    DESCRIPTION_MAX_CHARS,
    EVIDENCE_MAX_CHARS,
    SUGGESTED_FIX_MAX_CHARS,
    TITLE_MAX_CHARS,
    AgentDiagnostic,
    AgentRunResult,
    FindingCandidate,
    validate_safe_relative_path,
)
from app.aegis.redactor import RedactionError, secret_redactor
from app.aegis.repo_access import RepoAccessError
from app.db.models.aegis import (
    AuditDiagnosticRecord,
    AuditFinding,
    AuditFindingStatusEvent,
    AuditSession,
    EngineeringProject,
)
from app.schemas.aegis import (
    AuditSessionStatus,
    DiagnosticSeverity,
    FindingStatus,
)

MAX_FINDINGS_PER_SESSION = 500
MAX_DIAGNOSTICS_PER_SESSION = 200
MAX_REASON_CHARS = 500
MAX_DIAGNOSTIC_MESSAGE_CHARS = 500

_AGENT_CATEGORY_MAP: dict[str, str] = {
    "security_auditor": "security",
    "code_review": "code_quality",
    "architecture": "architecture",
    "database_api": "database_api",
    "qa_analyzer": "qa",
    "devops_analyzer": "devops",
}

_ERROR_DIAG_CODES: frozenset[str] = frozenset(
    {
        "AGENT_EXECUTION_ERROR",
        "PROVENANCE_VIOLATION",
        "SNAPSHOT_CONSISTENCY_ERROR",
        "SNAPSHOT_CONTENT_CHANGED",
        "SNAPSHOT_REVISION_CHANGED",
        "SNAPSHOT_TREE_CHANGED",
    }
)

_INFO_DIAG_CODES: frozenset[str] = frozenset(
    {
        "REPOSITORY_CHANGED_DURING_ANALYSIS",
    }
)

ALLOWED_FINDING_STATUS_TRANSITIONS: dict[FindingStatus, frozenset[FindingStatus]] = {
    FindingStatus.OPEN: frozenset(
        {
            FindingStatus.TRIAGED,
            FindingStatus.ACCEPTED,
            FindingStatus.FALSE_POSITIVE,
            FindingStatus.RESOLVED,
        }
    ),
    FindingStatus.TRIAGED: frozenset(
        {
            FindingStatus.ACCEPTED,
            FindingStatus.FALSE_POSITIVE,
            FindingStatus.RESOLVED,
            FindingStatus.REOPENED,
        }
    ),
    FindingStatus.ACCEPTED: frozenset(
        {
            FindingStatus.RESOLVED,
            FindingStatus.FALSE_POSITIVE,
            FindingStatus.REOPENED,
        }
    ),
    FindingStatus.FALSE_POSITIVE: frozenset(
        {
            FindingStatus.REOPENED,
        }
    ),
    FindingStatus.RESOLVED: frozenset(
        {
            FindingStatus.REOPENED,
        }
    ),
    FindingStatus.REOPENED: frozenset(
        {
            FindingStatus.TRIAGED,
            FindingStatus.ACCEPTED,
            FindingStatus.FALSE_POSITIVE,
            FindingStatus.RESOLVED,
        }
    ),
}

_SNAPSHOT_ID_RE = re.compile(r"^[^\s]{1,96}@snap:[0-9a-f]{16}$")
_REDACTED_FINDING_FIELDS = ("title", "description", "evidence", "suggested_fix")


class PersistenceError(RuntimeError):
    """Fail-closed persistence boundary error with safe error code (never embeds raw secrets)."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _extract_untrusted_model_dict(obj: Any) -> dict[str, Any] | None:
    if not isinstance(obj, BaseModel):
        return None
    payload = dict(getattr(obj, "__dict__", {}))
    extras = getattr(obj, "model_extra", None)
    if isinstance(extras, dict):
        payload.update(extras)
    return payload


def _redact_text_strict(value: str, *, max_length: int, field_name: str) -> str:
    try:
        redacted = secret_redactor.redact(value.strip(), max_length=max_length)
    except (RedactionError, Exception):
        raise PersistenceError(
            "REDACTION_FAILED",
            f"Secret redaction failed for {field_name}; raw content withheld.",
        ) from None
    if not redacted.text:
        raise PersistenceError("EMPTY_REQUIRED_FIELD", f"Required field '{field_name}' is empty.")
    return redacted.text


def compute_finding_fingerprint(finding: FindingCandidate) -> str:
    """Compute a conservative, deterministic SHA-256 fingerprint for a validated FindingCandidate."""
    normalized_evidence = " ".join(finding.evidence.split())
    canonical = (
        f"{finding.agent_id}|{finding.rule_id}|{finding.source_path}|"
        f"{finding.line_start or 0}|{normalized_evidence}"
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _classify_diagnostic_severity(code: str) -> DiagnosticSeverity:
    if code in _ERROR_DIAG_CODES:
        return DiagnosticSeverity.ERROR
    if code in _INFO_DIAG_CODES:
        return DiagnosticSeverity.INFO
    return DiagnosticSeverity.WARNING


def _revalidate_agent_run_result(
    expected_agent_id: str,
    raw_result: Any,
    expected_snapshot_id: str,
) -> tuple[AgentRunResult, list[FindingCandidate], list[AgentDiagnostic]]:
    """Independently re-validate untrusted AgentRunResult, findings, and diagnostics (blocks model_construct)."""
    res_payload = _extract_untrusted_model_dict(raw_result)
    if not isinstance(raw_result, AgentRunResult) or res_payload is None:
        raise PersistenceError("INVALID_AGENT_RESULT", "Agent result is not a valid AgentRunResult.")

    # Check raw findings & diagnostics before full validation so model_construct() bypasses are caught
    raw_findings = res_payload.get("findings")
    raw_diags = res_payload.get("diagnostics")
    if not isinstance(raw_findings, list) or not isinstance(raw_diags, list):
        raise PersistenceError("INVALID_AGENT_RESULT", "Agent result findings/diagnostics must be lists.")

    validated_findings: list[FindingCandidate] = []
    for raw_f in raw_findings:
        f_payload = _extract_untrusted_model_dict(raw_f)
        if not isinstance(raw_f, FindingCandidate) or f_payload is None:
            raise PersistenceError("INVALID_FINDING_SCHEMA", "Finding is not a valid FindingCandidate.")
        try:
            f_val = FindingCandidate.model_validate(f_payload)
        except ValidationError:
            raise PersistenceError("INVALID_FINDING_SCHEMA", "Finding failed strict schema re-validation.") from None

        # Block model_construct() smuggling unredacted or oversized text
        for field_name in _REDACTED_FINDING_FIELDS:
            raw_val = f_payload.get(field_name)
            if isinstance(raw_val, str) and raw_val.strip() != getattr(f_val, field_name):
                raise PersistenceError(
                    "REDACTION_BYPASS_DETECTED",
                    f"Finding field '{field_name}' bypassed mandatory redaction or length bounds.",
                )

        if f_val.agent_id != expected_agent_id:
            raise PersistenceError("PROVENANCE_MISMATCH", "Finding agent_id does not match executing agent.")
        if f_val.source_revision != expected_snapshot_id:
            raise PersistenceError("PROVENANCE_MISMATCH", "Finding source_revision does not match session snapshot.")
        try:
            validate_safe_relative_path(f_val.source_path)
        except RepoAccessError:
            raise PersistenceError("INVALID_SOURCE_PATH", "Finding source_path failed safe path validation.") from None

        validated_findings.append(f_val)

    validated_diags: list[AgentDiagnostic] = []
    for raw_d in raw_diags:
        d_payload = _extract_untrusted_model_dict(raw_d)
        if not isinstance(raw_d, AgentDiagnostic) or d_payload is None:
            raise PersistenceError("INVALID_DIAGNOSTIC_SCHEMA", "Diagnostic is not a valid AgentDiagnostic.")
        try:
            d_val = AgentDiagnostic.model_validate(d_payload)
        except ValidationError:
            raise PersistenceError("INVALID_DIAGNOSTIC_SCHEMA", "Diagnostic failed strict schema re-validation.") from None

        raw_msg = d_payload.get("message")
        if isinstance(raw_msg, str) and raw_msg.strip() != d_val.message:
            raise PersistenceError(
                "REDACTION_BYPASS_DETECTED",
                "Diagnostic message bypassed mandatory redaction or length bounds.",
            )
        validated_diags.append(d_val)

    try:
        validated_result = AgentRunResult.model_validate(
            {
                **res_payload,
                "findings": validated_findings,
                "diagnostics": validated_diags,
            }
        )
    except ValidationError:
        raise PersistenceError("INVALID_AGENT_RESULT", "AgentRunResult failed strict schema re-validation.") from None

    if validated_result.agent_id != expected_agent_id:
        raise PersistenceError("PROVENANCE_MISMATCH", "AgentRunResult agent_id does not match registry key.")
    if validated_result.status != "failed" and validated_result.source_revision != expected_snapshot_id:
        raise PersistenceError("PROVENANCE_MISMATCH", "AgentRunResult source_revision does not match snapshot.")

    return validated_result, validated_findings, validated_diags


class AuditPersistenceService:
    """Transactional persistence boundary for Aegis audit findings, diagnostics, and status history."""

    async def mark_session_failed(
        self,
        db: AsyncSession,
        *,
        session_id: str,
        user_id: str,
        error_code: str,
        expected_worker_id: str | None = None,
        now: datetime | None = None,
    ) -> None:
        """Mark a running audit session failed in its own dedicated transaction with strict fencing."""
        safe_code = error_code[:64] if error_code else "PERSISTENCE_FAILED"
        ts = _as_utc(now) if now is not None else _utc_now()
        conditions = [
            AuditSession.id == session_id,
            AuditSession.user_id == user_id,
            AuditSession.status == AuditSessionStatus.RUNNING.value,
            AuditSession.cancel_requested_at.is_(None),
        ]
        if expected_worker_id is not None:
            conditions.extend(
                [
                    AuditSession.worker_id == expected_worker_id,
                    AuditSession.lease_expires_at.is_not(None),
                    AuditSession.lease_expires_at > ts,
                ]
            )
        else:
            conditions.append(AuditSession.worker_id.is_(None))

        stmt = (
            update(AuditSession).execution_options(synchronize_session=False)
            .where(*conditions)
            .values(
                status=AuditSessionStatus.FAILED.value,
                error_code=safe_code,
                completed_at=ts,
                updated_at=ts,
            )
        )
        res = await db.execute(stmt)
        if res.rowcount != 1:
            await db.rollback()
            raise PersistenceError(
                "STALE_WORKER_CONFLICT",
                "Cannot mark audit session failed: worker lease expired, cancelled, or session superseded.",
            )
        await db.commit()

    async def persist_run_results(
        self,
        db: AsyncSession,
        *,
        session_id: str,
        project_id: str,
        user_id: str,
        snapshot_id: str,
        results: Mapping[str, AgentRunResult],
        base_revision: str | None = None,
        expected_worker_id: str | None = None,
        now: datetime | None = None,
    ) -> AuditSession:
        """Validate and atomically persist findings, diagnostics, counts, and final session status.

        If validation or persistence fails, the persistence transaction is rolled back and
        the session is marked failed in a separate transaction.
        """
        if not snapshot_id or not _SNAPSHOT_ID_RE.match(snapshot_id):
            raise PersistenceError("INVALID_SNAPSHOT_ID", "Snapshot identity is missing or malformed.")

        # Re-fetch project and session inside the transaction; never trust caller-provided ORM objects
        proj_res = await db.execute(
            select(EngineeringProject).where(
                EngineeringProject.id == project_id,
                EngineeringProject.user_id == user_id,
            )
        )
        project = proj_res.scalar_one_or_none()
        if project is None:
            raise PersistenceError("PROJECT_NOT_FOUND", "Project not found for authenticated owner.")

        sess_res = await db.execute(
            select(AuditSession).where(
                AuditSession.id == session_id,
                AuditSession.user_id == user_id,
                AuditSession.project_id == project.id,
            )
        )
        session = sess_res.scalar_one_or_none()
        if session is None:
            raise PersistenceError("SESSION_NOT_FOUND", "Audit session not found for project and owner.")
        check_now = _as_utc(now) if now is not None else _utc_now()
        if session.status != AuditSessionStatus.RUNNING.value:
            raise PersistenceError(
                "SESSION_NOT_RUNNING",
                f"Cannot persist results into session with status '{session.status}'.",
            )
        if expected_worker_id is not None:
            if (
                session.worker_id != expected_worker_id
                or session.lease_expires_at is None
                or _as_utc(session.lease_expires_at) <= check_now
                or session.cancel_requested_at is not None
            ):
                raise PersistenceError(
                    "STALE_WORKER_CONFLICT",
                    "Worker lease is invalid, expired, cancelled, or superseded by another worker.",
                )
        elif session.worker_id is not None or session.cancel_requested_at is not None:
            raise PersistenceError(
                "STALE_WORKER_CONFLICT",
                "Session is owned by a worker or has a pending cancellation.",
            )

        selected_agents = list(session.selected_agents_json or [])
        if not selected_agents:
            raise PersistenceError("EMPTY_SELECTED_AGENTS", "Audit session has no selected specialist agents.")

        expected_agent_set = set(selected_agents)
        unknown_agents = set(results.keys()) - expected_agent_set
        if unknown_agents:
            raise PersistenceError(
                "INVALID_AGENT_ID",
                "Results include an agent not authorized for this audit session.",
            )

        try:
            ts = check_now
            validated_findings_all: list[FindingCandidate] = []
            validated_diags_all: list[tuple[str, AgentDiagnostic]] = []
            agent_statuses: dict[str, str] = {}
            total_files = 0
            total_bytes = 0

            for agent_id in sorted(selected_agents):
                if agent_id not in results:
                    raise PersistenceError(
                        "MISSING_AGENT_RESULT",
                        f"Expected result missing for selected agent '{agent_id}'.",
                    )
                val_res, val_findings, val_diags = _revalidate_agent_run_result(
                    agent_id, results[agent_id], snapshot_id
                )
                agent_statuses[agent_id] = val_res.status
                total_files += max(0, val_res.files_inspected)
                total_bytes += max(0, val_res.bytes_inspected)
                validated_findings_all.extend(val_findings)
                for diag in val_diags:
                    validated_diags_all.append((agent_id, diag))

            if len(validated_findings_all) > MAX_FINDINGS_PER_SESSION:
                raise PersistenceError(
                    "FINDING_LIMIT_EXCEEDED",
                    f"Session exceeded maximum persisted findings limit ({MAX_FINDINGS_PER_SESSION}).",
                )
            if len(validated_diags_all) > MAX_DIAGNOSTICS_PER_SESSION:
                raise PersistenceError(
                    "DIAGNOSTIC_LIMIT_EXCEEDED",
                    f"Session exceeded maximum persisted diagnostics limit ({MAX_DIAGNOSTICS_PER_SESSION}).",
                )

            # Compute fingerprints and reject duplicates within the same session
            fingerprints: list[str] = []
            seen_fps: set[str] = set()
            for finding in validated_findings_all:
                fp = compute_finding_fingerprint(finding)
                if fp in seen_fps:
                    raise PersistenceError(
                        "DUPLICATE_FINDING_FINGERPRINT",
                        "Duplicate finding fingerprint detected within the same audit session.",
                    )
                seen_fps.add(fp)
                fingerprints.append(fp)

            # Look up earliest first_seen_at for exact (project_id, fingerprint) matches
            prior_first_seen: dict[str, datetime] = {}
            if fingerprints:
                prior_rows = (
                    await db.execute(
                        select(AuditFinding.fingerprint, func.min(AuditFinding.first_seen_at))
                        .where(
                            AuditFinding.project_id == project.id,
                            AuditFinding.user_id == user_id,
                            AuditFinding.fingerprint.in_(fingerprints),
                        )
                        .group_by(AuditFinding.fingerprint)
                    )
                ).all()
                prior_first_seen = {fp: ts for fp, ts in prior_rows if ts is not None}

            severity_counts: dict[str, int] = {}
            classification_counts: dict[str, int] = {}

            for finding, fp in zip(validated_findings_all, fingerprints):
                safe_title = _redact_text_strict(finding.title, max_length=TITLE_MAX_CHARS, field_name="title")
                safe_desc = _redact_text_strict(
                    finding.description, max_length=DESCRIPTION_MAX_CHARS, field_name="description"
                )
                safe_evid = _redact_text_strict(finding.evidence, max_length=EVIDENCE_MAX_CHARS, field_name="evidence")
                safe_fix = _redact_text_strict(
                    finding.suggested_fix, max_length=SUGGESTED_FIX_MAX_CHARS, field_name="suggested_fix"
                )
                category = _AGENT_CATEGORY_MAP.get(finding.agent_id, "general")
                first_seen = prior_first_seen.get(fp, ts)

                db.add(
                    AuditFinding(
                        session_id=session.id,
                        project_id=project.id,
                        user_id=user_id,
                        agent_name=finding.agent_id,
                        category=category,
                        rule_id=finding.rule_id,
                        rule_version=finding.rule_version,
                        fingerprint=fp,
                        classification=finding.classification.value,
                        severity=finding.severity.value,
                        confidence=finding.confidence,
                        verification_status=finding.verification_status.value,
                        source_revision=snapshot_id,
                        file_path=finding.source_path,
                        line_start=finding.line_start,
                        line_end=finding.line_end,
                        title=safe_title,
                        description=safe_desc,
                        evidence_snippet=safe_evid,
                        remediation=safe_fix,
                        related_finding_ids_json=[],
                        finding_status=FindingStatus.OPEN.value,
                        false_positive_reason=None,
                        first_seen_at=first_seen,
                        last_seen_at=ts,
                        created_at=ts,
                        updated_at=ts,
                    )
                )
                severity_counts[finding.severity.value] = severity_counts.get(finding.severity.value, 0) + 1
                classification_counts[finding.classification.value] = (
                    classification_counts.get(finding.classification.value, 0) + 1
                )

            for agent_id, diag in validated_diags_all:
                safe_msg = _redact_text_strict(
                    diag.message, max_length=MAX_DIAGNOSTIC_MESSAGE_CHARS, field_name="diagnostic_message"
                )
                db.add(
                    AuditDiagnosticRecord(
                        session_id=session.id,
                        project_id=project.id,
                        user_id=user_id,
                        agent_id=agent_id,
                        diagnostic_severity=_classify_diagnostic_severity(diag.code).value,
                        diagnostic_code=diag.code,
                        safe_message=safe_msg,
                        source_path=diag.source_path,
                        created_at=ts,
                    )
                )

            statuses_set = set(agent_statuses.values())
            if statuses_set == {"completed"}:
                final_status = AuditSessionStatus.COMPLETED
                final_error = None
            elif statuses_set == {"failed"}:
                final_status = AuditSessionStatus.FAILED
                final_error = "ALL_AGENTS_FAILED"
            else:
                final_status = AuditSessionStatus.PARTIALLY_COMPLETED
                final_error = None

            fence_conditions = [
                AuditSession.id == session.id,
                AuditSession.user_id == user_id,
                AuditSession.project_id == project.id,
                AuditSession.status == AuditSessionStatus.RUNNING.value,
                AuditSession.cancel_requested_at.is_(None),
            ]
            if expected_worker_id is not None:
                fence_conditions.extend(
                    [
                        AuditSession.worker_id == expected_worker_id,
                        AuditSession.lease_expires_at.is_not(None),
                        AuditSession.lease_expires_at > ts,
                    ]
                )
            else:
                fence_conditions.append(AuditSession.worker_id.is_(None))

            upd_res = await db.execute(
                update(AuditSession).execution_options(synchronize_session=False)
                .where(*fence_conditions)
                .values(
                    source_revision=base_revision or snapshot_id.split("@snap:", 1)[0],
                    snapshot_id=snapshot_id,
                    agent_statuses_json=agent_statuses,
                    files_scanned=total_files,
                    bytes_scanned=total_bytes,
                    findings_count=len(validated_findings_all),
                    summary_json={
                        "severity_counts": severity_counts,
                        "classification_counts": classification_counts,
                        "diagnostics_count": len(validated_diags_all),
                    },
                    status=final_status.value,
                    error_code=final_error,
                    completed_at=ts,
                    updated_at=ts,
                )
            )
            if upd_res.rowcount != 1:
                await db.rollback()
                raise PersistenceError(
                    "STALE_WORKER_CONFLICT",
                    "Worker lease expired, cancelled, or superseded before persistence commit.",
                )

            await db.commit()
            await db.refresh(session)
            return session

        except PersistenceError as exc:
            await db.rollback()
            if exc.code == "STALE_WORKER_CONFLICT":
                raise
            try:
                await self.mark_session_failed(
                    db,
                    session_id=session_id,
                    user_id=user_id,
                    error_code=exc.code,
                    expected_worker_id=expected_worker_id,
                    now=ts,
                )
            except PersistenceError as fence_exc:
                if fence_exc.code != "STALE_WORKER_CONFLICT":
                    raise
            raise
        except IntegrityError:
            await db.rollback()
            try:
                await self.mark_session_failed(
                    db,
                    session_id=session_id,
                    user_id=user_id,
                    error_code="PERSISTENCE_INTEGRITY_ERROR",
                    expected_worker_id=expected_worker_id,
                    now=ts,
                )
            except PersistenceError as fence_exc:
                if fence_exc.code != "STALE_WORKER_CONFLICT":
                    raise
            raise PersistenceError(
                "PERSISTENCE_INTEGRITY_ERROR",
                "Database integrity constraint violated during audit persistence.",
            ) from None
        except Exception:
            await db.rollback()
            try:
                await self.mark_session_failed(
                    db,
                    session_id=session_id,
                    user_id=user_id,
                    error_code="PERSISTENCE_FAILED",
                    expected_worker_id=expected_worker_id,
                    now=ts,
                )
            except PersistenceError as fence_exc:
                if fence_exc.code != "STALE_WORKER_CONFLICT":
                    raise
            raise PersistenceError(
                "PERSISTENCE_FAILED",
                "Unexpected error during audit persistence; transaction rolled back.",
            ) from None

    async def update_finding_status(
        self,
        db: AsyncSession,
        *,
        finding_id: str,
        user_id: str,
        new_status: FindingStatus,
        reason: str | None = None,
        expected_current_status: FindingStatus | None = None,
    ) -> tuple[AuditFinding, AuditFindingStatusEvent]:
        """Atomically update a finding's status and append an AuditFindingStatusEvent."""
        res = await db.execute(
            select(AuditFinding).where(
                AuditFinding.id == finding_id,
                AuditFinding.user_id == user_id,
            )
        )
        finding = res.scalar_one_or_none()
        if finding is None:
            raise PersistenceError("FINDING_NOT_FOUND", "Audit finding not found for authenticated owner.")

        current_status = FindingStatus(finding.finding_status)
        if expected_current_status is not None and current_status != expected_current_status:
            raise PersistenceError(
                "CONCURRENT_STATUS_CONFLICT",
                "Finding status was modified concurrently.",
            )

        allowed = ALLOWED_FINDING_STATUS_TRANSITIONS.get(current_status, frozenset())
        if new_status not in allowed:
            raise PersistenceError(
                "INVALID_STATUS_TRANSITION",
                f"Transition from '{current_status.value}' to '{new_status.value}' is not permitted.",
            )

        safe_reason: str | None = None
        if reason is not None and reason.strip():
            safe_reason = _redact_text_strict(reason, max_length=MAX_REASON_CHARS, field_name="reason")

        if new_status == FindingStatus.FALSE_POSITIVE and not safe_reason:
            raise PersistenceError(
                "REASON_REQUIRED",
                "A non-empty reason is required when marking a finding as false_positive.",
            )

        now = _utc_now()
        fp_reason = safe_reason if new_status == FindingStatus.FALSE_POSITIVE else finding.false_positive_reason

        # Atomic conditional UPDATE protects against concurrent status updates
        upd = (
            update(AuditFinding)
            .where(
                AuditFinding.id == finding.id,
                AuditFinding.user_id == user_id,
                AuditFinding.finding_status == current_status.value,
            )
            .values(
                finding_status=new_status.value,
                false_positive_reason=fp_reason,
                updated_at=now,
            )
        )
        upd_result = await db.execute(upd)
        if upd_result.rowcount != 1:
            await db.rollback()
            raise PersistenceError(
                "CONCURRENT_STATUS_CONFLICT",
                "Finding status was modified concurrently.",
            )

        event = AuditFindingStatusEvent(
            finding_id=finding.id,
            project_id=finding.project_id,
            user_id=user_id,
            previous_status=current_status.value,
            new_status=new_status.value,
            reason=safe_reason,
            created_at=now,
        )
        db.add(event)
        await db.commit()
        await db.refresh(finding)
        await db.refresh(event)
        return finding, event
