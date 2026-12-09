"""Aegis Stage B2.2.1 deterministic audit report builder and read-only owner-scoped service.

Security & architectural invariants:
- AuditReportBuilder is pure and deterministic: zero DB queries, filesystem ops, agents, or network calls.
- AuditReportService performs strictly read-only, owner-scoped, SQL-bounded queries (aggregates in SQL,
  paginated slices for findings and diagnostics).
- Defensive secret redaction runs on every user-visible text field and fails closed on RedactionError.
- Project root_path is NEVER included in report responses.
- Reports are generated only for terminal sessions; queued/running fail closed with SESSION_NOT_TERMINAL.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import math
from typing import Any, Mapping, Sequence, TypeVar
from uuid import UUID
from pydantic import BaseModel, ValidationError
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.aegis.agents.base import (
    DESCRIPTION_MAX_CHARS,
    EVIDENCE_MAX_CHARS,
    SUGGESTED_FIX_MAX_CHARS,
    TITLE_MAX_CHARS,
)
from app.aegis.persistence import MAX_DIAGNOSTIC_MESSAGE_CHARS, MAX_REASON_CHARS
from app.aegis.redactor import RedactionError, secret_redactor
from app.db.models.aegis import (
    AuditDiagnosticRecord,
    AuditFinding,
    AuditSession,
    EngineeringProject,
)
from app.schemas.aegis import (
    AccessMode,
    AgentCoverageItem,
    AnalysisMode,
    AuditBudgetConfig,
    AuditDiagnosticResponse,
    AuditFindingResponse,
    AuditReportProjectRef,
    AuditReportResponse,
    AuditReportSummary,
    AuditSessionStatus,
    DiagnosticSeverity,
    FindingClassification,
    FindingSeverity,
    FindingStatus,
    FindingVerificationStatus,
    PaginatedDiagnosticsPage,
    PaginatedFindingsPage,
    ReportCompletenessStatus,
    ReportGenerationMetadata,
    ReportLimitation,
    ScanCoverageSummary,
)

REPORT_SCHEMA_VERSION = "1.0.0"
DEFAULT_PAGE_LIMIT = 50
MAX_PAGE_LIMIT = 200
MAX_PROJECT_NAME_CHARS = 160
MAX_LIMITATION_MESSAGE_CHARS = 500
MAX_REPORT_LIMITATIONS = 100

_TERMINAL_SESSION_STATUSES: frozenset[str] = frozenset(
    {
        AuditSessionStatus.COMPLETED.value,
        AuditSessionStatus.PARTIALLY_COMPLETED.value,
        AuditSessionStatus.FAILED.value,
        AuditSessionStatus.CANCELLED.value,
        AuditSessionStatus.TIMED_OUT.value,
    }
)

_SEVERITY_RANK: dict[str, int] = {
    FindingSeverity.CRITICAL.value: 0,
    FindingSeverity.HIGH.value: 1,
    FindingSeverity.MEDIUM.value: 2,
    FindingSeverity.LOW.value: 3,
    FindingSeverity.INFO.value: 4,
}

_CLASSIFICATION_RANK: dict[str, int] = {
    FindingClassification.CONFIRMED_VULNERABILITY.value: 0,
    FindingClassification.PROBABLE_ISSUE.value: 1,
    FindingClassification.INFORMATIONAL.value: 2,
}

_DIAG_SEVERITY_RANK: dict[str, int] = {
    DiagnosticSeverity.ERROR.value: 0,
    DiagnosticSeverity.WARNING.value: 1,
    DiagnosticSeverity.INFO.value: 2,
}

_VERIFIED_STATUSES: frozenset[str] = frozenset(
    {
        FindingVerificationStatus.DETERMINISTIC_VERIFIED.value,
        FindingVerificationStatus.USER_CONFIRMED.value,
    }
)

_UNVERIFIED_STATUSES: frozenset[str] = frozenset(
    {
        FindingVerificationStatus.HEURISTIC_UNVERIFIED.value,
        FindingVerificationStatus.AI_INFERRED.value,
    }
)


class ReportingError(RuntimeError):
    """Fail-closed reporting error with sanitized code and HTTP status hint."""

    def __init__(self, code: str, message: str, *, http_status: int = 400) -> None:
        self.code = code
        self.http_status = http_status
        super().__init__(message)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


_ModelT = TypeVar("_ModelT", bound=BaseModel)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _require_utc_timestamp(value: Any, field_name: str) -> datetime:
    if not isinstance(value, datetime):
        raise ReportingError(
            "REPORT_DATA_CORRUPTED",
            f"Persisted timestamp '{field_name}' is missing or invalid.",
            http_status=500,
        )
    return _as_utc(value)


def _optional_utc_timestamp(value: Any, field_name: str) -> datetime | None:
    if value is None:
        return None
    return _require_utc_timestamp(value, field_name)


def _parse_non_empty_str(value: Any, *, max_length: int, field_name: str) -> str:
    if not isinstance(value, str):
        raise ReportingError(
            "REPORT_DATA_CORRUPTED",
            f"Persisted field '{field_name}' is missing or invalid.",
            http_status=500,
        )
    stripped = value.strip()
    if not stripped:
        raise ReportingError(
            "REPORT_DATA_CORRUPTED",
            f"Persisted field '{field_name}' is empty.",
            http_status=500,
        )
    return stripped[:max_length]


def _parse_confidence(value: Any, field_name: str = "finding.confidence") -> float:
    if value is None or isinstance(value, bool):
        raise ReportingError(
            "REPORT_DATA_CORRUPTED",
            f"Persisted numeric field '{field_name}' is missing or invalid.",
            http_status=500,
        )
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        raise ReportingError(
            "REPORT_DATA_CORRUPTED",
            f"Persisted numeric field '{field_name}' is invalid.",
            http_status=500,
        ) from None
    if not math.isfinite(numeric) or numeric < 0.0 or numeric > 1.0:
        raise ReportingError(
            "REPORT_DATA_CORRUPTED",
            f"Persisted numeric field '{field_name}' is out of allowed bounds.",
            http_status=500,
        )
    return numeric


def _parse_optional_int(value: Any, field_name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ReportingError(
            "REPORT_DATA_CORRUPTED",
            f"Persisted integer field '{field_name}' is invalid.",
            http_status=500,
        )
    return value


def _parse_non_negative_int(value: Any, field_name: str, *, allow_none_as_zero: bool = False) -> int:
    if value is None:
        if allow_none_as_zero:
            return 0
        raise ReportingError(
            "REPORT_DATA_CORRUPTED",
            f"Persisted counter '{field_name}' is missing.",
            http_status=500,
        )
    if isinstance(value, bool):
        raise ReportingError(
            "REPORT_DATA_CORRUPTED",
            f"Persisted counter '{field_name}' is invalid.",
            http_status=500,
        )
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        raise ReportingError(
            "REPORT_DATA_CORRUPTED",
            f"Persisted counter '{field_name}' is invalid.",
            http_status=500,
        ) from None
    if parsed < 0:
        raise ReportingError(
            "REPORT_DATA_CORRUPTED",
            f"Persisted counter '{field_name}' is negative.",
            http_status=500,
        )
    return parsed


def _construct_model(model_cls: type[_ModelT], context_label: str, **kwargs: Any) -> _ModelT:
    try:
        return model_cls(**kwargs)
    except (ValidationError, TypeError, ValueError, AttributeError):
        raise ReportingError(
            "REPORT_DATA_CORRUPTED",
            f"Persisted {context_label} data failed validation.",
            http_status=500,
        ) from None


def _redact_required(value: Any, *, max_length: int, field_name: str) -> str:
    if not isinstance(value, str):
        raise ReportingError(
            "REPORT_DATA_CORRUPTED",
            f"Persisted report field '{field_name}' is invalid.",
            http_status=500,
        )
    try:
        redacted = secret_redactor.redact(value.strip(), max_length=max_length)
    except (RedactionError, Exception):
        raise ReportingError(
            "REDACTION_FAILED",
            f"Secret redaction failed for '{field_name}'; content withheld.",
            http_status=500,
        ) from None
    if not redacted.text:
        raise ReportingError(
            "REPORT_DATA_CORRUPTED",
            f"Persisted report field '{field_name}' is empty.",
            http_status=500,
        )
    return redacted.text


def _redact_optional(value: Any, *, max_length: int, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ReportingError(
            "REPORT_DATA_CORRUPTED",
            f"Persisted report field '{field_name}' is invalid.",
            http_status=500,
        )
    stripped = value.strip()
    if not stripped:
        return None
    try:
        redacted = secret_redactor.redact(stripped, max_length=max_length)
    except (RedactionError, Exception):
        raise ReportingError(
            "REDACTION_FAILED",
            f"Secret redaction failed for '{field_name}'; content withheld.",
            http_status=500,
        ) from None
    return redacted.text or None


def _parse_enum(enum_cls: type, raw_value: Any, field_name: str) -> Any:
    if not isinstance(raw_value, str):
        raise ReportingError(
            "REPORT_DATA_CORRUPTED",
            f"Persisted value for '{field_name}' is invalid.",
            http_status=500,
        )
    try:
        return enum_cls(raw_value)
    except ValueError:
        raise ReportingError(
            "REPORT_DATA_CORRUPTED",
            f"Persisted value for '{field_name}' is not a recognized enum value.",
            http_status=500,
        ) from None


def _parse_uuid(raw_value: Any, field_name: str) -> UUID:
    try:
        return UUID(str(raw_value))
    except (ValueError, TypeError):
        raise ReportingError(
            "REPORT_DATA_CORRUPTED",
            f"Persisted identifier '{field_name}' is malformed.",
            http_status=500,
        ) from None


def _sanitize_audit_config(raw_config: Any, limitations: list[ReportLimitation]) -> dict[str, Any]:
    if not isinstance(raw_config, dict):
        limitations.append(
            ReportLimitation(
                code="MALFORMED_AUDIT_CONFIG",
                message="Persisted audit configuration metadata was malformed and omitted.",
            )
        )
        return {}
    if not raw_config:
        return {}
    try:
        validated = AuditBudgetConfig.model_validate(raw_config)
        return validated.model_dump()
    except Exception:
        limitations.append(
            ReportLimitation(
                code="MALFORMED_AUDIT_CONFIG",
                message="Persisted audit configuration did not match the expected schema and was sanitized.",
            )
        )
        return {}


def _sanitize_selected_agents(raw_agents: Any, limitations: list[ReportLimitation]) -> list[str]:
    if not isinstance(raw_agents, list) or not all(isinstance(a, str) and a.strip() for a in raw_agents):
        limitations.append(
            ReportLimitation(
                code="MALFORMED_SELECTED_AGENTS",
                message="Persisted selected agents metadata was malformed and sanitized.",
            )
        )
        return []
    return sorted({a.strip()[:64] for a in raw_agents})


def _sanitize_agent_statuses(raw_statuses: Any, limitations: list[ReportLimitation]) -> dict[str, str]:
    if not isinstance(raw_statuses, dict):
        limitations.append(
            ReportLimitation(
                code="MALFORMED_AGENT_STATUSES",
                message="Persisted agent execution statuses metadata was malformed and sanitized.",
            )
        )
        return {}
    sanitized: dict[str, str] = {}
    had_invalid = False
    for k, v in raw_statuses.items():
        if isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip():
            sanitized[k.strip()[:64]] = v.strip()[:32]
        else:
            had_invalid = True
    if had_invalid:
        limitations.append(
            ReportLimitation(
                code="MALFORMED_AGENT_STATUSES",
                message="One or more persisted agent status entries were malformed and omitted.",
            )
        )
    return dict(sorted(sanitized.items()))


@dataclass(frozen=True)
class AuditReportInputs:
    """Validated, pre-fetched read-only inputs for deterministic report construction."""

    project: EngineeringProject
    session: AuditSession
    findings_slice: Sequence[AuditFinding]
    total_findings_unfiltered: int
    total_findings_filtered: int
    findings_limit: int
    findings_offset: int
    diagnostics_slice: Sequence[AuditDiagnosticRecord]
    total_diagnostics: int
    diagnostics_limit: int
    diagnostics_offset: int
    severity_counts: Mapping[str, int]
    classification_counts: Mapping[str, int]
    verification_status_counts: Mapping[str, int]
    finding_status_counts: Mapping[str, int]
    diagnostic_severity_counts: Mapping[str, int]
    findings_by_agent: Mapping[str, int]
    diagnostics_by_agent: Mapping[str, int]
    generated_at: datetime | None = None


class AuditReportBuilder:
    """Pure, deterministic JSON report builder with zero DB, filesystem, agent, or network access."""

    def build(self, inputs: AuditReportInputs) -> AuditReportResponse:
        session = inputs.session
        project = inputs.project

        session_status = _parse_enum(AuditSessionStatus, session.status, "session.status")
        if session_status.value not in _TERMINAL_SESSION_STATUSES:
            raise ReportingError(
                "SESSION_NOT_TERMINAL",
                "Audit report can only be generated for terminal audit sessions.",
                http_status=409,
            )

        analysis_mode = _parse_enum(AnalysisMode, session.analysis_mode, "session.analysis_mode")
        access_mode = _parse_enum(AccessMode, project.access_mode, "project.access_mode")
        session_uuid = _parse_uuid(session.id, "session.id")
        project_uuid = _parse_uuid(project.id, "project.id")

        if str(session.project_id) != str(project.id) or str(session.user_id) != str(project.user_id):
            raise ReportingError(
                "REPORT_DATA_CORRUPTED",
                "Audit session ownership does not match project ownership.",
                http_status=500,
            )

        limitations: list[ReportLimitation] = []
        selected_agents = _sanitize_selected_agents(session.selected_agents_json, limitations)
        agent_statuses = _sanitize_agent_statuses(session.agent_statuses_json, limitations)
        audit_config = _sanitize_audit_config(session.audit_config_json, limitations)

        # Completeness status and session-level limitations
        if session_status == AuditSessionStatus.COMPLETED:
            completeness = ReportCompletenessStatus.COMPLETE
        elif session_status == AuditSessionStatus.PARTIALLY_COMPLETED:
            completeness = ReportCompletenessStatus.PARTIAL
            limitations.append(
                ReportLimitation(
                    code="PARTIAL_AUDIT_COVERAGE",
                    message="One or more specialist agents did not complete; report coverage is partial.",
                )
            )
        elif session_status == AuditSessionStatus.FAILED:
            completeness = ReportCompletenessStatus.INCOMPLETE
            limitations.append(
                ReportLimitation(
                    code="AUDIT_FAILED",
                    message="Audit session failed before completion; results reflect only persisted state.",
                )
            )
        elif session_status == AuditSessionStatus.CANCELLED:
            completeness = ReportCompletenessStatus.INCOMPLETE
            limitations.append(
                ReportLimitation(
                    code="AUDIT_CANCELLED",
                    message="Audit session was cancelled before completion; results reflect only persisted state.",
                )
            )
        else:
            completeness = ReportCompletenessStatus.INCOMPLETE
            limitations.append(
                ReportLimitation(
                    code="AUDIT_TIMED_OUT",
                    message="Audit session timed out before completion; results reflect only persisted state.",
                )
            )

        # Agent coverage (deterministic sorted order)
        all_agent_ids = sorted(
            set(selected_agents)
            | set(agent_statuses.keys())
            | set(inputs.findings_by_agent.keys())
            | set(inputs.diagnostics_by_agent.keys())
        )
        agent_coverage: list[AgentCoverageItem] = []
        for aid in all_agent_ids:
            st = agent_statuses.get(aid, "not_run")
            agent_coverage.append(
                _construct_model(
                    AgentCoverageItem,
                    "agent coverage",
                    agent_id=_parse_non_empty_str(aid, max_length=64, field_name="agent_coverage.agent_id"),
                    status=_parse_non_empty_str(st, max_length=32, field_name="agent_coverage.status"),
                    findings_count=_parse_non_negative_int(
                        inputs.findings_by_agent.get(aid, 0), "agent_coverage.findings_count"
                    ),
                    diagnostics_count=_parse_non_negative_int(
                        inputs.diagnostics_by_agent.get(aid, 0), "agent_coverage.diagnostics_count"
                    ),
                )
            )
            if session_status in (AuditSessionStatus.COMPLETED, AuditSessionStatus.PARTIALLY_COMPLETED) and st != "completed":
                limitations.append(
                    ReportLimitation(
                        code="AGENT_INCOMPLETE",
                        message=f"Specialist agent '{aid}' finished with status '{st}'.",
                        agent_id=aid,
                    )
                )

        # Aggregate count maps validated against known enums
        severity_counts = self._build_enum_counts(FindingSeverity, inputs.severity_counts, "finding.severity")
        classification_counts = self._build_enum_counts(
            FindingClassification, inputs.classification_counts, "finding.classification"
        )
        verification_counts = self._build_enum_counts(
            FindingVerificationStatus, inputs.verification_status_counts, "finding.verification_status"
        )
        finding_status_counts = self._build_enum_counts(
            FindingStatus, inputs.finding_status_counts, "finding.finding_status"
        )
        diag_severity_counts = self._build_enum_counts(
            DiagnosticSeverity, inputs.diagnostic_severity_counts, "diagnostic.diagnostic_severity"
        )

        if diag_severity_counts.get(DiagnosticSeverity.ERROR.value, 0) > 0:
            limitations.append(
                ReportLimitation(
                    code="ERROR_DIAGNOSTICS_PRESENT",
                    message="One or more error-severity diagnostics were recorded during this audit.",
                )
            )

        verified_count = sum(verification_counts[k] for k in _VERIFIED_STATUSES)
        unverified_count = sum(verification_counts[k] for k in _UNVERIFIED_STATUSES)

        # Defensive redaction + deterministic ordering of findings page
        finding_items: list[AuditFindingResponse] = []
        for f in inputs.findings_slice:
            sev = _parse_enum(FindingSeverity, f.severity, "finding.severity")
            cls = _parse_enum(FindingClassification, f.classification, "finding.classification")
            ver = _parse_enum(FindingVerificationStatus, f.verification_status, "finding.verification_status")
            fst = _parse_enum(FindingStatus, f.finding_status, "finding.finding_status")
            if f.source_revision is not None and not isinstance(f.source_revision, str):
                raise ReportingError(
                    "REPORT_DATA_CORRUPTED",
                    "Persisted field 'finding.source_revision' is invalid.",
                    http_status=500,
                )
            finding_items.append(
                _construct_model(
                    AuditFindingResponse,
                    "finding",
                    finding_id=_parse_uuid(f.id, "finding.id"),
                    session_id=session_uuid,
                    project_id=project_uuid,
                    agent_id=_parse_non_empty_str(f.agent_name, max_length=64, field_name="finding.agent_name"),
                    category=_parse_non_empty_str(f.category, max_length=32, field_name="finding.category"),
                    rule_id=_parse_non_empty_str(f.rule_id, max_length=128, field_name="finding.rule_id"),
                    rule_version=_parse_non_empty_str(f.rule_version, max_length=32, field_name="finding.rule_version"),
                    fingerprint=_parse_non_empty_str(f.fingerprint, max_length=64, field_name="finding.fingerprint"),
                    classification=cls,
                    severity=sev,
                    confidence=_parse_confidence(f.confidence, "finding.confidence"),
                    verification_status=ver,
                    source_revision=f.source_revision,
                    source_path=_parse_non_empty_str(f.file_path, max_length=1024, field_name="finding.file_path"),
                    line_start=_parse_optional_int(f.line_start, "finding.line_start"),
                    line_end=_parse_optional_int(f.line_end, "finding.line_end"),
                    title=_redact_required(f.title, max_length=TITLE_MAX_CHARS, field_name="finding.title"),
                    description=_redact_required(
                        f.description, max_length=DESCRIPTION_MAX_CHARS, field_name="finding.description"
                    ),
                    evidence=_redact_optional(
                        f.evidence_snippet, max_length=EVIDENCE_MAX_CHARS, field_name="finding.evidence"
                    ),
                    suggested_fix=_redact_required(
                        f.remediation, max_length=SUGGESTED_FIX_MAX_CHARS, field_name="finding.suggested_fix"
                    ),
                    finding_status=fst,
                    false_positive_reason=_redact_optional(
                        f.false_positive_reason,
                        max_length=MAX_REASON_CHARS,
                        field_name="finding.false_positive_reason",
                    ),
                    first_seen_at=_require_utc_timestamp(f.first_seen_at, "finding.first_seen_at"),
                    last_seen_at=_require_utc_timestamp(f.last_seen_at, "finding.last_seen_at"),
                    created_at=_require_utc_timestamp(f.created_at, "finding.created_at"),
                    updated_at=_require_utc_timestamp(f.updated_at, "finding.updated_at"),
                )
            )

        finding_items.sort(
            key=lambda item: (
                _SEVERITY_RANK[item.severity.value],
                _CLASSIFICATION_RANK[item.classification.value],
                item.source_path,
                item.line_start or 0,
                item.agent_id,
                item.rule_id,
                item.fingerprint,
                str(item.finding_id),
            )
        )

        # Defensive redaction + deterministic ordering of diagnostics page
        diag_items: list[AuditDiagnosticResponse] = []
        for d in inputs.diagnostics_slice:
            dsev = _parse_enum(DiagnosticSeverity, d.diagnostic_severity, "diagnostic.diagnostic_severity")
            if d.source_path is not None and not isinstance(d.source_path, str):
                raise ReportingError(
                    "REPORT_DATA_CORRUPTED",
                    "Persisted field 'diagnostic.source_path' is invalid.",
                    http_status=500,
                )
            diag_items.append(
                _construct_model(
                    AuditDiagnosticResponse,
                    "diagnostic",
                    diagnostic_id=_parse_uuid(d.id, "diagnostic.id"),
                    session_id=session_uuid,
                    project_id=project_uuid,
                    agent_id=_parse_non_empty_str(d.agent_id, max_length=64, field_name="diagnostic.agent_id"),
                    diagnostic_severity=dsev,
                    diagnostic_code=_parse_non_empty_str(
                        d.diagnostic_code, max_length=64, field_name="diagnostic.diagnostic_code"
                    ),
                    safe_message=_redact_required(
                        d.safe_message,
                        max_length=MAX_DIAGNOSTIC_MESSAGE_CHARS,
                        field_name="diagnostic.safe_message",
                    ),
                    source_path=d.source_path[:1024] if d.source_path is not None else None,
                    created_at=_require_utc_timestamp(d.created_at, "diagnostic.created_at"),
                )
            )

        diag_items.sort(
            key=lambda item: (
                _DIAG_SEVERITY_RANK[item.diagnostic_severity.value],
                item.agent_id,
                item.diagnostic_code,
                item.source_path or "",
                item.created_at,
                str(item.diagnostic_id),
            )
        )

        # Redact and deterministically sort limitations
        safe_limitations: list[ReportLimitation] = []
        for lim in limitations[:MAX_REPORT_LIMITATIONS]:
            safe_limitations.append(
                _construct_model(
                    ReportLimitation,
                    "limitation",
                    code=_parse_non_empty_str(lim.code, max_length=64, field_name="limitation.code"),
                    message=_redact_required(
                        lim.message,
                        max_length=MAX_LIMITATION_MESSAGE_CHARS,
                        field_name="limitation.message",
                    ),
                    agent_id=lim.agent_id[:64] if lim.agent_id else None,
                )
            )
        safe_limitations.sort(key=lambda item: (item.code, item.agent_id or "", item.message))

        project_ref = _construct_model(
            AuditReportProjectRef,
            "project",
            project_id=project_uuid,
            name=_redact_required(project.name, max_length=MAX_PROJECT_NAME_CHARS, field_name="project.name"),
            access_mode=access_mode,
        )

        gen_ts = _require_utc_timestamp(inputs.generated_at, "generated_at") if inputs.generated_at is not None else _utc_now()

        scan_coverage = _construct_model(
            ScanCoverageSummary,
            "scan coverage",
            files_scanned=_parse_non_negative_int(session.files_scanned, "session.files_scanned", allow_none_as_zero=True),
            bytes_scanned=_parse_non_negative_int(session.bytes_scanned, "session.bytes_scanned", allow_none_as_zero=True),
            total_findings=_parse_non_negative_int(inputs.total_findings_unfiltered, "scan_coverage.total_findings"),
            total_diagnostics=_parse_non_negative_int(inputs.total_diagnostics, "scan_coverage.total_diagnostics"),
        )
        summary = _construct_model(
            AuditReportSummary,
            "summary",
            severity_counts=severity_counts,
            classification_counts=classification_counts,
            verification_status_counts=verification_counts,
            finding_status_counts=finding_status_counts,
            diagnostic_severity_counts=diag_severity_counts,
            verified_findings_count=verified_count,
            unverified_observations_count=unverified_count,
        )
        findings_page = _construct_model(
            PaginatedFindingsPage,
            "findings page",
            items=finding_items,
            total=_parse_non_negative_int(inputs.total_findings_filtered, "findings.total"),
            limit=inputs.findings_limit,
            offset=inputs.findings_offset,
            has_more=(inputs.findings_offset + len(finding_items)) < inputs.total_findings_filtered,
        )
        diagnostics_page = _construct_model(
            PaginatedDiagnosticsPage,
            "diagnostics page",
            items=diag_items,
            total=_parse_non_negative_int(inputs.total_diagnostics, "diagnostics.total"),
            limit=inputs.diagnostics_limit,
            offset=inputs.diagnostics_offset,
            has_more=(inputs.diagnostics_offset + len(diag_items)) < inputs.total_diagnostics,
        )
        generation_metadata = _construct_model(
            ReportGenerationMetadata,
            "generation metadata",
            generated_at=gen_ts,
            started_at=_optional_utc_timestamp(session.started_at, "session.started_at"),
            completed_at=_optional_utc_timestamp(session.completed_at, "session.completed_at"),
            attempt_count=_parse_non_negative_int(session.attempt_count, "session.attempt_count", allow_none_as_zero=True),
        )

        return _construct_model(
            AuditReportResponse,
            "audit report",
            report_schema_version=REPORT_SCHEMA_VERSION,
            session_id=session_uuid,
            project=project_ref,
            analysis_mode=analysis_mode,
            source_revision=session.source_revision,
            snapshot_id=session.snapshot_id,
            audit_config=audit_config,
            status=session_status,
            completeness_status=completeness,
            error_code=session.error_code,
            selected_agents=selected_agents,
            agent_statuses=agent_statuses,
            agent_coverage=agent_coverage,
            scan_coverage=scan_coverage,
            summary=summary,
            findings=findings_page,
            diagnostics=diagnostics_page,
            limitations=safe_limitations,
            generation_metadata=generation_metadata,
        )

    @staticmethod
    def _build_enum_counts(enum_cls: type, raw_counts: Mapping[str, int], field_name: str) -> dict[str, int]:
        allowed = [member.value for member in enum_cls]
        counts = {k: 0 for k in allowed}
        for key, cnt in raw_counts.items():
            if key not in counts:
                raise ReportingError(
                    "REPORT_DATA_CORRUPTED",
                    f"Persisted aggregate key for '{field_name}' is not a recognized enum value.",
                    http_status=500,
                )
            counts[key] = _parse_non_negative_int(cnt, f"{field_name}.{key}")
        return counts


class AuditReportService:
    """Read-only, owner-scoped service that fetches bounded SQL aggregates/pages and builds reports."""

    def __init__(self, *, builder: AuditReportBuilder | None = None) -> None:
        self._builder = builder or AuditReportBuilder()

    async def generate_report(
        self,
        db: AsyncSession,
        *,
        user_id: str,
        session_id: str,
        findings_limit: int = DEFAULT_PAGE_LIMIT,
        findings_offset: int = 0,
        diagnostics_limit: int = DEFAULT_PAGE_LIMIT,
        diagnostics_offset: int = 0,
        severity: FindingSeverity | None = None,
        finding_status: FindingStatus | None = None,
        agent_id: str | None = None,
        generated_at: datetime | None = None,
    ) -> AuditReportResponse:
        if (
            findings_limit < 1
            or findings_limit > MAX_PAGE_LIMIT
            or findings_offset < 0
            or diagnostics_limit < 1
            or diagnostics_limit > MAX_PAGE_LIMIT
            or diagnostics_offset < 0
        ):
            raise ReportingError(
                "INVALID_PAGINATION",
                f"Pagination limits must be between 1 and {MAX_PAGE_LIMIT} and offsets must be non-negative.",
                http_status=400,
            )

        session = (
            await db.execute(
                select(AuditSession).where(
                    AuditSession.id == session_id,
                    AuditSession.user_id == user_id,
                )
            )
        ).scalar_one_or_none()
        if session is None:
            raise ReportingError("SESSION_NOT_FOUND", "Audit session not found.", http_status=404)

        project = (
            await db.execute(
                select(EngineeringProject).where(
                    EngineeringProject.id == session.project_id,
                    EngineeringProject.user_id == user_id,
                )
            )
        ).scalar_one_or_none()
        if project is None:
            raise ReportingError("SESSION_NOT_FOUND", "Audit session not found.", http_status=404)

        session_status = _parse_enum(AuditSessionStatus, session.status, "session.status")
        if session_status.value not in _TERMINAL_SESSION_STATUSES:
            raise ReportingError(
                "SESSION_NOT_TERMINAL",
                "Audit report can only be generated for terminal audit sessions.",
                http_status=409,
            )

        base_finding_scope = (
            AuditFinding.session_id == session.id,
            AuditFinding.project_id == project.id,
            AuditFinding.user_id == user_id,
        )
        base_diag_scope = (
            AuditDiagnosticRecord.session_id == session.id,
            AuditDiagnosticRecord.project_id == project.id,
            AuditDiagnosticRecord.user_id == user_id,
        )

        # Compute all aggregate counts in SQL (never load unbounded collections)
        severity_counts = dict(
            (
                await db.execute(
                    select(AuditFinding.severity, func.count())
                    .where(*base_finding_scope)
                    .group_by(AuditFinding.severity)
                )
            ).all()
        )
        classification_counts = dict(
            (
                await db.execute(
                    select(AuditFinding.classification, func.count())
                    .where(*base_finding_scope)
                    .group_by(AuditFinding.classification)
                )
            ).all()
        )
        verification_counts = dict(
            (
                await db.execute(
                    select(AuditFinding.verification_status, func.count())
                    .where(*base_finding_scope)
                    .group_by(AuditFinding.verification_status)
                )
            ).all()
        )
        finding_status_counts = dict(
            (
                await db.execute(
                    select(AuditFinding.finding_status, func.count())
                    .where(*base_finding_scope)
                    .group_by(AuditFinding.finding_status)
                )
            ).all()
        )
        findings_by_agent = dict(
            (
                await db.execute(
                    select(AuditFinding.agent_name, func.count())
                    .where(*base_finding_scope)
                    .group_by(AuditFinding.agent_name)
                )
            ).all()
        )
        total_findings_unfiltered = sum(int(c) for c in severity_counts.values())

        diag_severity_counts = dict(
            (
                await db.execute(
                    select(AuditDiagnosticRecord.diagnostic_severity, func.count())
                    .where(*base_diag_scope)
                    .group_by(AuditDiagnosticRecord.diagnostic_severity)
                )
            ).all()
        )
        diagnostics_by_agent = dict(
            (
                await db.execute(
                    select(AuditDiagnosticRecord.agent_id, func.count())
                    .where(*base_diag_scope)
                    .group_by(AuditDiagnosticRecord.agent_id)
                )
            ).all()
        )
        total_diagnostics = sum(int(c) for c in diag_severity_counts.values())

        # Filtered & paginated findings query with deterministic SQL ordering
        filtered_finding_scope = list(base_finding_scope)
        if severity is not None:
            filtered_finding_scope.append(AuditFinding.severity == severity.value)
        if finding_status is not None:
            filtered_finding_scope.append(AuditFinding.finding_status == finding_status.value)
        if agent_id is not None:
            filtered_finding_scope.append(AuditFinding.agent_name == agent_id)

        total_findings_filtered = int(
            (
                await db.execute(
                    select(func.count()).select_from(AuditFinding).where(*filtered_finding_scope)
                )
            ).scalar_one()
        )

        severity_order = case(_SEVERITY_RANK, value=AuditFinding.severity, else_=99)
        classification_order = case(_CLASSIFICATION_RANK, value=AuditFinding.classification, else_=99)
        findings_slice = (
            await db.execute(
                select(AuditFinding)
                .where(*filtered_finding_scope)
                .order_by(
                    severity_order.asc(),
                    classification_order.asc(),
                    AuditFinding.file_path.asc(),
                    func.coalesce(AuditFinding.line_start, 0).asc(),
                    AuditFinding.agent_name.asc(),
                    AuditFinding.rule_id.asc(),
                    AuditFinding.fingerprint.asc(),
                    AuditFinding.id.asc(),
                )
                .limit(findings_limit)
                .offset(findings_offset)
            )
        ).scalars().all()

        # Paginated diagnostics query with deterministic SQL ordering
        diag_sev_order = case(_DIAG_SEVERITY_RANK, value=AuditDiagnosticRecord.diagnostic_severity, else_=99)
        diagnostics_slice = (
            await db.execute(
                select(AuditDiagnosticRecord)
                .where(*base_diag_scope)
                .order_by(
                    diag_sev_order.asc(),
                    AuditDiagnosticRecord.agent_id.asc(),
                    AuditDiagnosticRecord.diagnostic_code.asc(),
                    func.coalesce(AuditDiagnosticRecord.source_path, "").asc(),
                    AuditDiagnosticRecord.created_at.asc(),
                    AuditDiagnosticRecord.id.asc(),
                )
                .limit(diagnostics_limit)
                .offset(diagnostics_offset)
            )
        ).scalars().all()

        return self._builder.build(
            AuditReportInputs(
                project=project,
                session=session,
                findings_slice=findings_slice,
                total_findings_unfiltered=total_findings_unfiltered,
                total_findings_filtered=total_findings_filtered,
                findings_limit=findings_limit,
                findings_offset=findings_offset,
                diagnostics_slice=diagnostics_slice,
                total_diagnostics=total_diagnostics,
                diagnostics_limit=diagnostics_limit,
                diagnostics_offset=diagnostics_offset,
                severity_counts=severity_counts,
                classification_counts=classification_counts,
                verification_status_counts=verification_counts,
                finding_status_counts=finding_status_counts,
                diagnostic_severity_counts=diag_severity_counts,
                findings_by_agent=findings_by_agent,
                diagnostics_by_agent=diagnostics_by_agent,
                generated_at=generated_at,
            )
        )
