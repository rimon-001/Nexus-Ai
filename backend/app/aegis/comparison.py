"""Aegis Stage B2.2.2 deterministic audit comparison engine and read-only owner-scoped service.

Security & architectural invariants:
- AuditComparisonEngine is pure and deterministic: zero DB queries, filesystem ops, agents, or network calls.
- AuditComparisonService performs strictly read-only, owner-scoped, SQL-bounded queries
  (<= MAX_FINDINGS_PER_SESSION and <= MAX_DIAGNOSTICS_PER_SESSION per session).
- Conservative two-tier matching:
  * Tier 1: Exact 1:1 fingerprint match with identity verification and duplicate-collision quarantine.
  * Tier 2: Unique 1:1 non-empty normalized-evidence match within (agent_id, rule_id, normalized_source_path).
  * No structural singleton fallback; no speculative matching across agents, rules, or paths.
- Because v0.6.3 persists no immutable per-file scan manifest, NEW and RESOLVED are never emitted;
  all unmatched findings are classified INCONCLUSIVE with explicit limitation codes.
- Technical and metadata changes are tracked separately; triage changes never independently trigger CHANGED.
- Diagnostic duplicates are preserved via deterministic multiset pairing (never collapsed into sets).
- Project root_path is NEVER included in comparison responses.
"""
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import PurePosixPath
from typing import Any, Sequence
from uuid import UUID
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.aegis.agents.base import (
    DESCRIPTION_MAX_CHARS,
    EVIDENCE_MAX_CHARS,
    SUGGESTED_FIX_MAX_CHARS,
    TITLE_MAX_CHARS,
)
from app.aegis.persistence import (
    MAX_DIAGNOSTIC_MESSAGE_CHARS,
    MAX_DIAGNOSTICS_PER_SESSION,
    MAX_FINDINGS_PER_SESSION,
    MAX_REASON_CHARS,
)
from app.aegis.reporting import (
    DEFAULT_PAGE_LIMIT,
    MAX_LIMITATION_MESSAGE_CHARS,
    MAX_PAGE_LIMIT,
    MAX_PROJECT_NAME_CHARS,
    MAX_REPORT_LIMITATIONS,
    ReportingError,
    _DIAG_SEVERITY_RANK,
    _SEVERITY_RANK,
    _TERMINAL_SESSION_STATUSES,
    _construct_model,
    _optional_utc_timestamp,
    _parse_confidence,
    _parse_enum,
    _parse_non_empty_str,
    _parse_non_negative_int,
    _parse_optional_int,
    _parse_uuid,
    _redact_optional,
    _redact_required,
    _require_utc_timestamp,
    _sanitize_agent_statuses,
    _sanitize_audit_config,
    _sanitize_selected_agents,
    _utc_now,
)
from app.db.models.aegis import (
    AuditDiagnosticRecord,
    AuditFinding,
    AuditSession,
    EngineeringProject,
)
from app.schemas.aegis import (
    AccessMode,
    AgentComparisonCoverage,
    AnalysisMode,
    AuditComparisonResponse,
    AuditDiagnosticResponse,
    AuditFindingResponse,
    AuditReportProjectRef,
    AuditSessionStatus,
    ComparisonClassification,
    ComparisonFindingItem,
    ComparisonMatchStrength,
    ComparisonSessionRef,
    ComparisonSummaryCounts,
    DiagnosticComparisonGroup,
    DiagnosticComparisonPair,
    DiagnosticComparisonSummary,
    DiagnosticSeverity,
    ExclusionConfigEquivalence,
    FindingClassification,
    FindingSeverity,
    FindingStatus,
    FindingVerificationStatus,
    PaginatedComparisonItemsPage,
    ReportLimitation,
)

COMPARISON_SCHEMA_VERSION = "1.0.0"

_CLASSIFICATION_RANK: dict[str, int] = {
    ComparisonClassification.NEW.value: 0,
    ComparisonClassification.CHANGED.value: 1,
    ComparisonClassification.PERSISTENT.value: 2,
    ComparisonClassification.RESOLVED.value: 3,
    ComparisonClassification.INCONCLUSIVE.value: 4,
}

_COVERAGE_COMPROMISING_DIAG_CODES: frozenset[str] = frozenset(
    {
        "AGENT_EXECUTION_ERROR",
        "PROVENANCE_VIOLATION",
        "SNAPSHOT_CONSISTENCY_ERROR",
        "SNAPSHOT_CONTENT_CHANGED",
        "SNAPSHOT_REVISION_CHANGED",
        "SNAPSHOT_TREE_CHANGED",
        "REPOSITORY_CHANGED_DURING_ANALYSIS",
        "FILE_SKIPPED",
        "FILE_LIMIT_REACHED",
        "BYTE_BUDGET_EXCEEDED",
        "READ_ERROR",
        "TIMEOUT",
    }
)


class ComparisonError(RuntimeError):
    """Fail-closed comparison error with sanitized code and HTTP status hint."""

    def __init__(self, code: str, message: str, *, http_status: int = 400) -> None:
        self.code = code
        self.http_status = http_status
        super().__init__(message)


def _translate_reporting_error(exc: ReportingError) -> ComparisonError:
    if exc.code == "REPORT_DATA_CORRUPTED":
        return ComparisonError("COMPARISON_DATA_CORRUPTED", str(exc), http_status=500)
    return ComparisonError(exc.code, str(exc), http_status=exc.http_status)


def _call_safe(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except ReportingError as exc:
        raise _translate_reporting_error(exc) from None


def _canonical_agent_id(raw: Any, field_name: str) -> str:
    """Explicit canonical mapping from persisted agent_name / agent_id to agent_id."""
    return _call_safe(_parse_non_empty_str, raw, max_length=64, field_name=field_name)


def _normalize_source_path(raw_path: str) -> str:
    cleaned = raw_path.replace("\\", "/").strip()
    if not cleaned:
        return ""
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if not cleaned:
        return ""
    normalized = str(PurePosixPath(cleaned))
    return "" if normalized == "." else normalized


def _normalize_evidence(evidence: str | None) -> str:
    if not evidence:
        return ""
    return " ".join(evidence.strip().split())


def _build_safe_finding(
    f: AuditFinding,
    *,
    session_uuid: UUID,
    project_uuid: UUID,
) -> AuditFindingResponse:
    sev = _call_safe(_parse_enum, FindingSeverity, f.severity, "finding.severity")
    cls = _call_safe(_parse_enum, FindingClassification, f.classification, "finding.classification")
    ver = _call_safe(_parse_enum, FindingVerificationStatus, f.verification_status, "finding.verification_status")
    fst = _call_safe(_parse_enum, FindingStatus, f.finding_status, "finding.finding_status")
    if f.source_revision is not None and not isinstance(f.source_revision, str):
        raise ComparisonError(
            "COMPARISON_DATA_CORRUPTED",
            "Persisted field 'finding.source_revision' is invalid.",
            http_status=500,
        )
    return _call_safe(
        _construct_model,
        AuditFindingResponse,
        "finding",
        finding_id=_call_safe(_parse_uuid, f.id, "finding.id"),
        session_id=session_uuid,
        project_id=project_uuid,
        agent_id=_canonical_agent_id(f.agent_name, "finding.agent_name"),
        category=_call_safe(_parse_non_empty_str, f.category, max_length=32, field_name="finding.category"),
        rule_id=_call_safe(_parse_non_empty_str, f.rule_id, max_length=128, field_name="finding.rule_id"),
        rule_version=_call_safe(_parse_non_empty_str, f.rule_version, max_length=32, field_name="finding.rule_version"),
        fingerprint=_call_safe(_parse_non_empty_str, f.fingerprint, max_length=64, field_name="finding.fingerprint"),
        classification=cls,
        severity=sev,
        confidence=_call_safe(_parse_confidence, f.confidence, "finding.confidence"),
        verification_status=ver,
        source_revision=f.source_revision,
        source_path=_call_safe(_parse_non_empty_str, f.file_path, max_length=1024, field_name="finding.file_path"),
        line_start=_call_safe(_parse_optional_int, f.line_start, "finding.line_start"),
        line_end=_call_safe(_parse_optional_int, f.line_end, "finding.line_end"),
        title=_call_safe(_redact_required, f.title, max_length=TITLE_MAX_CHARS, field_name="finding.title"),
        description=_call_safe(
            _redact_required, f.description, max_length=DESCRIPTION_MAX_CHARS, field_name="finding.description"
        ),
        evidence=_call_safe(
            _redact_optional, f.evidence_snippet, max_length=EVIDENCE_MAX_CHARS, field_name="finding.evidence"
        ),
        suggested_fix=_call_safe(
            _redact_required, f.remediation, max_length=SUGGESTED_FIX_MAX_CHARS, field_name="finding.suggested_fix"
        ),
        finding_status=fst,
        false_positive_reason=_call_safe(
            _redact_optional,
            f.false_positive_reason,
            max_length=MAX_REASON_CHARS,
            field_name="finding.false_positive_reason",
        ),
        first_seen_at=_call_safe(_require_utc_timestamp, f.first_seen_at, "finding.first_seen_at"),
        last_seen_at=_call_safe(_require_utc_timestamp, f.last_seen_at, "finding.last_seen_at"),
        created_at=_call_safe(_require_utc_timestamp, f.created_at, "finding.created_at"),
        updated_at=_call_safe(_require_utc_timestamp, f.updated_at, "finding.updated_at"),
    )


def _build_safe_diagnostic(
    d: AuditDiagnosticRecord,
    *,
    session_uuid: UUID,
    project_uuid: UUID,
) -> AuditDiagnosticResponse:
    dsev = _call_safe(_parse_enum, DiagnosticSeverity, d.diagnostic_severity, "diagnostic.diagnostic_severity")
    if d.source_path is not None and not isinstance(d.source_path, str):
        raise ComparisonError(
            "COMPARISON_DATA_CORRUPTED",
            "Persisted field 'diagnostic.source_path' is invalid.",
            http_status=500,
        )
    return _call_safe(
        _construct_model,
        AuditDiagnosticResponse,
        "diagnostic",
        diagnostic_id=_call_safe(_parse_uuid, d.id, "diagnostic.id"),
        session_id=session_uuid,
        project_id=project_uuid,
        agent_id=_canonical_agent_id(d.agent_id, "diagnostic.agent_id"),
        diagnostic_severity=dsev,
        diagnostic_code=_call_safe(
            _parse_non_empty_str, d.diagnostic_code, max_length=64, field_name="diagnostic.diagnostic_code"
        ),
        safe_message=_call_safe(
            _redact_required,
            d.safe_message,
            max_length=MAX_DIAGNOSTIC_MESSAGE_CHARS,
            field_name="diagnostic.safe_message",
        ),
        source_path=d.source_path[:1024] if d.source_path is not None else None,
        created_at=_call_safe(_require_utc_timestamp, d.created_at, "diagnostic.created_at"),
    )


@dataclass(frozen=True)
class AuditComparisonInputs:
    """Validated, pre-loaded read-only inputs for deterministic two-session comparison."""

    project: EngineeringProject
    baseline_session: AuditSession
    target_session: AuditSession
    baseline_findings: Sequence[AuditFinding]
    target_findings: Sequence[AuditFinding]
    baseline_diagnostics: Sequence[AuditDiagnosticRecord]
    target_diagnostics: Sequence[AuditDiagnosticRecord]
    limit: int = DEFAULT_PAGE_LIMIT
    offset: int = 0
    classification_filter: ComparisonClassification | None = None
    severity_filter: FindingSeverity | None = None
    agent_id_filter: str | None = None
    generated_at: datetime | None = None


class AuditComparisonEngine:
    """Pure, deterministic comparison engine with zero DB, filesystem, agent, or network access."""

    def compare(self, inputs: AuditComparisonInputs) -> AuditComparisonResponse:
        if inputs.limit < 1 or inputs.limit > MAX_PAGE_LIMIT or inputs.offset < 0:
            raise ComparisonError(
                "INVALID_PAGINATION",
                f"Pagination limit must be between 1 and {MAX_PAGE_LIMIT} and offset must be non-negative.",
                http_status=400,
            )

        project = inputs.project
        baseline = inputs.baseline_session
        target = inputs.target_session

        project_uuid = _call_safe(_parse_uuid, project.id, "project.id")
        baseline_uuid = _call_safe(_parse_uuid, baseline.id, "baseline_session.id")
        target_uuid = _call_safe(_parse_uuid, target.id, "target_session.id")

        if baseline_uuid == target_uuid:
            raise ComparisonError(
                "IDENTICAL_SESSION_COMPARISON",
                "Baseline and target audit sessions must be distinct.",
                http_status=400,
            )

        if str(baseline.project_id) != str(project.id) or str(target.project_id) != str(project.id):
            raise ComparisonError(
                "CROSS_PROJECT_COMPARISON_DENIED",
                "Audit sessions must belong to the same engineering project.",
                http_status=400,
            )

        if str(baseline.user_id) != str(project.user_id) or str(target.user_id) != str(project.user_id):
            raise ComparisonError(
                "COMPARISON_DATA_CORRUPTED",
                "Audit session ownership does not match project ownership.",
                http_status=500,
            )

        b_status = _call_safe(_parse_enum, AuditSessionStatus, baseline.status, "baseline_session.status")
        t_status = _call_safe(_parse_enum, AuditSessionStatus, target.status, "target_session.status")
        if b_status.value not in _TERMINAL_SESSION_STATUSES or t_status.value not in _TERMINAL_SESSION_STATUSES:
            raise ComparisonError(
                "SESSION_NOT_TERMINAL",
                "Audit comparison requires both baseline and target sessions to be in terminal states.",
                http_status=409,
            )

        b_mode = _call_safe(_parse_enum, AnalysisMode, baseline.analysis_mode, "baseline_session.analysis_mode")
        t_mode = _call_safe(_parse_enum, AnalysisMode, target.analysis_mode, "target_session.analysis_mode")
        access_mode = _call_safe(_parse_enum, AccessMode, project.access_mode, "project.access_mode")

        limitations: list[ReportLimitation] = []
        b_selected = _sanitize_selected_agents(baseline.selected_agents_json, limitations)
        t_selected = _sanitize_selected_agents(target.selected_agents_json, limitations)
        b_statuses = _sanitize_agent_statuses(baseline.agent_statuses_json, limitations)
        t_statuses = _sanitize_agent_statuses(target.agent_statuses_json, limitations)
        b_config = _sanitize_audit_config(baseline.audit_config_json, limitations)
        t_config = _sanitize_audit_config(target.audit_config_json, limitations)

        # Normalize and defensively redact all findings and diagnostics
        b_findings = [
            _build_safe_finding(f, session_uuid=baseline_uuid, project_uuid=project_uuid)
            for f in inputs.baseline_findings
        ]
        t_findings = [
            _build_safe_finding(f, session_uuid=target_uuid, project_uuid=project_uuid)
            for f in inputs.target_findings
        ]
        b_diags = [
            _build_safe_diagnostic(d, session_uuid=baseline_uuid, project_uuid=project_uuid)
            for d in inputs.baseline_diagnostics
        ]
        t_diags = [
            _build_safe_diagnostic(d, session_uuid=target_uuid, project_uuid=project_uuid)
            for d in inputs.target_diagnostics
        ]

        # Session timestamps & exclusion configuration stability (approved updated_at rule)
        b_started = _call_safe(_optional_utc_timestamp, baseline.started_at, "baseline_session.started_at")
        b_completed = _call_safe(_optional_utc_timestamp, baseline.completed_at, "baseline_session.completed_at")
        t_started = _call_safe(_optional_utc_timestamp, target.started_at, "target_session.started_at")
        t_completed = _call_safe(_optional_utc_timestamp, target.completed_at, "target_session.completed_at")
        p_updated = _call_safe(_optional_utc_timestamp, project.updated_at, "project.updated_at")

        if p_updated is not None and b_started is not None and t_started is not None and p_updated < min(b_started, t_started):
            exclusion_status = ExclusionConfigEquivalence.STABLE
        else:
            exclusion_status = ExclusionConfigEquivalence.UNVERIFIED
            limitations.append(
                ReportLimitation(
                    code="EXCLUSION_CONFIG_UNVERIFIABLE",
                    message="Project exclusion settings may have changed after the earlier session started or timestamps are missing.",
                )
            )

        # Config and mode compatibility (informational + limitation tracking)
        configs_compatible = bool(b_config) and bool(t_config) and (b_config == t_config)
        config_compatible = (b_mode == t_mode) and configs_compatible
        if b_mode != t_mode:
            limitations.append(
                ReportLimitation(
                    code="INCOMPATIBLE_ANALYSIS_MODE",
                    message="Baseline and target sessions used different analysis modes.",
                )
            )
        if not configs_compatible:
            limitations.append(
                ReportLimitation(
                    code="INCOMPATIBLE_AUDIT_CONFIG",
                    message="Baseline and target sessions have missing, malformed, or incompatible persisted audit budget configurations.",
                )
            )

        if b_status != AuditSessionStatus.COMPLETED:
            limitations.append(
                ReportLimitation(
                    code="BASELINE_SESSION_INCOMPLETE",
                    message=f"Baseline session ended with status '{b_status.value}'; absence-based conclusions are not supported.",
                )
            )
        if t_status != AuditSessionStatus.COMPLETED:
            limitations.append(
                ReportLimitation(
                    code="TARGET_SESSION_INCOMPLETE",
                    message=f"Target session ended with status '{t_status.value}'; absence-based conclusions are not supported.",
                )
            )

        # Coverage-compromising diagnostics by agent
        b_cov_diag_agents = {
            d.agent_id
            for d in b_diags
            if d.diagnostic_severity == DiagnosticSeverity.ERROR
            or d.diagnostic_code in _COVERAGE_COMPROMISING_DIAG_CODES
        }
        t_cov_diag_agents = {
            d.agent_id
            for d in t_diags
            if d.diagnostic_severity == DiagnosticSeverity.ERROR
            or d.diagnostic_code in _COVERAGE_COMPROMISING_DIAG_CODES
        }

        # Per-agent finding counts and coverage diff
        b_counts_by_agent: dict[str, int] = defaultdict(int)
        for f in b_findings:
            b_counts_by_agent[f.agent_id] += 1
        t_counts_by_agent: dict[str, int] = defaultdict(int)
        for f in t_findings:
            t_counts_by_agent[f.agent_id] += 1

        all_agents = sorted(
            set(b_selected)
            | set(t_selected)
            | set(b_statuses.keys())
            | set(t_statuses.keys())
            | set(b_counts_by_agent.keys())
            | set(t_counts_by_agent.keys())
        )
        agent_coverage_diff: list[AgentComparisonCoverage] = []
        for aid in all_agents:
            bst = b_statuses.get(aid, "not_run")
            tst = t_statuses.get(aid, "not_run")
            acodes: list[str] = []
            if aid not in b_selected and bst == "not_run":
                acodes.append("AGENT_OMITTED_IN_BASELINE")
            elif bst != "completed":
                acodes.append("AGENT_INCOMPLETE_IN_BASELINE")
            if aid not in t_selected and tst == "not_run":
                acodes.append("AGENT_OMITTED_IN_TARGET")
            elif tst != "completed":
                acodes.append("AGENT_INCOMPLETE_IN_TARGET")
            if aid in b_cov_diag_agents:
                acodes.append("BASELINE_COVERAGE_DIAGNOSTICS")
            if aid in t_cov_diag_agents:
                acodes.append("TARGET_COVERAGE_DIAGNOSTICS")
            agent_coverage_diff.append(
                _call_safe(
                    _construct_model,
                    AgentComparisonCoverage,
                    "agent coverage diff",
                    agent_id=aid,
                    baseline_status=bst,
                    target_status=tst,
                    baseline_findings_count=b_counts_by_agent.get(aid, 0),
                    target_findings_count=t_counts_by_agent.get(aid, 0),
                    limitation_codes=sorted(acodes),
                )
            )

        # =====================================================================
        # Two-Tier Conservative Finding Matching (No Structural Singleton Fallback)
        # =====================================================================
        comparison_items: list[ComparisonFindingItem] = []

        # Tier 1: Exact Fingerprint Match with duplicate-collision quarantine
        b_by_fp: dict[str, list[AuditFindingResponse]] = defaultdict(list)
        for f in b_findings:
            b_by_fp[f.fingerprint].append(f)
        t_by_fp: dict[str, list[AuditFindingResponse]] = defaultdict(list)
        for f in t_findings:
            t_by_fp[f.fingerprint].append(f)

        unmatched_b: list[AuditFindingResponse] = []
        unmatched_t: list[AuditFindingResponse] = []

        for fp in sorted(set(b_by_fp.keys()) | set(t_by_fp.keys())):
            blist = b_by_fp.get(fp, [])
            tlist = t_by_fp.get(fp, [])
            if len(blist) > 1 or len(tlist) > 1:
                b_ids = sorted((x.finding_id for x in blist), key=str)
                t_ids = sorted((x.finding_id for x in tlist), key=str)
                for b in blist:
                    comparison_items.append(
                        self._make_unmatched_item(
                            baseline_finding=b,
                            target_finding=None,
                            match_strength=ComparisonMatchStrength.AMBIGUOUS,
                            reason="DUPLICATE_FINGERPRINT_COLLISION",
                            candidate_ids=t_ids or [x for x in b_ids if x != b.finding_id],
                        )
                    )
                for t in tlist:
                    comparison_items.append(
                        self._make_unmatched_item(
                            baseline_finding=None,
                            target_finding=t,
                            match_strength=ComparisonMatchStrength.AMBIGUOUS,
                            reason="DUPLICATE_FINGERPRINT_COLLISION",
                            candidate_ids=b_ids or [x for x in t_ids if x != t.finding_id],
                        )
                    )
            elif len(blist) == 1 and len(tlist) == 1:
                b, t = blist[0], tlist[0]
                if (
                    b.agent_id == t.agent_id
                    and b.rule_id == t.rule_id
                    and _normalize_source_path(b.source_path) == _normalize_source_path(t.source_path)
                ):
                    comparison_items.append(
                        self._classify_matched_pair(b, t, match_strength=ComparisonMatchStrength.EXACT_FINGERPRINT)
                    )
                else:
                    comparison_items.append(
                        self._make_unmatched_item(
                            baseline_finding=b,
                            target_finding=None,
                            match_strength=ComparisonMatchStrength.AMBIGUOUS,
                            reason="FINGERPRINT_IDENTITY_MISMATCH",
                            candidate_ids=[t.finding_id],
                        )
                    )
                    comparison_items.append(
                        self._make_unmatched_item(
                            baseline_finding=None,
                            target_finding=t,
                            match_strength=ComparisonMatchStrength.AMBIGUOUS,
                            reason="FINGERPRINT_IDENTITY_MISMATCH",
                            candidate_ids=[b.finding_id],
                        )
                    )
            else:
                unmatched_b.extend(blist)
                unmatched_t.extend(tlist)

        # Tier 2: Unique Non-Empty Normalized-Evidence Structural Match (omits rule_version)
        b_struct: dict[tuple[str, str, str], list[AuditFindingResponse]] = defaultdict(list)
        for b in unmatched_b:
            b_struct[(b.agent_id, b.rule_id, _normalize_source_path(b.source_path))].append(b)
        t_struct: dict[tuple[str, str, str], list[AuditFindingResponse]] = defaultdict(list)
        for t in unmatched_t:
            t_struct[(t.agent_id, t.rule_id, _normalize_source_path(t.source_path))].append(t)

        still_unmatched_b: list[AuditFindingResponse] = []
        still_unmatched_t: list[AuditFindingResponse] = []

        for skey in sorted(set(b_struct.keys()) | set(t_struct.keys())):
            blist = b_struct.get(skey, [])
            tlist = t_struct.get(skey, [])
            if not blist or not tlist:
                still_unmatched_b.extend(blist)
                still_unmatched_t.extend(tlist)
                continue

            b_by_ev: dict[str, list[AuditFindingResponse]] = defaultdict(list)
            for b in blist:
                b_by_ev[_normalize_evidence(b.evidence)].append(b)
            t_by_ev: dict[str, list[AuditFindingResponse]] = defaultdict(list)
            for t in tlist:
                t_by_ev[_normalize_evidence(t.evidence)].append(t)

            for ev_key in sorted(set(b_by_ev.keys()) | set(t_by_ev.keys())):
                bev = b_by_ev.get(ev_key, [])
                tev = t_by_ev.get(ev_key, [])
                if not ev_key:
                    # Empty evidence is ineligible for Tier 2 matching; no singleton fallback.
                    still_unmatched_b.extend(bev)
                    still_unmatched_t.extend(tev)
                elif len(bev) == 1 and len(tev) == 1:
                    comparison_items.append(
                        self._classify_matched_pair(
                            bev[0], tev[0], match_strength=ComparisonMatchStrength.STRUCTURAL_EVIDENCE
                        )
                    )
                elif len(bev) >= 1 and len(tev) >= 1:
                    # Ambiguous 1-to-many or many-to-many structural evidence match
                    b_ids = sorted((x.finding_id for x in bev), key=str)
                    t_ids = sorted((x.finding_id for x in tev), key=str)
                    for b in bev:
                        comparison_items.append(
                            self._make_unmatched_item(
                                baseline_finding=b,
                                target_finding=None,
                                match_strength=ComparisonMatchStrength.AMBIGUOUS,
                                reason="AMBIGUOUS_ONE_TO_MANY_MATCH",
                                candidate_ids=t_ids,
                            )
                        )
                    for t in tev:
                        comparison_items.append(
                            self._make_unmatched_item(
                                baseline_finding=None,
                                target_finding=t,
                                match_strength=ComparisonMatchStrength.AMBIGUOUS,
                                reason="AMBIGUOUS_ONE_TO_MANY_MATCH",
                                candidate_ids=b_ids,
                            )
                        )
                else:
                    still_unmatched_b.extend(bev)
                    still_unmatched_t.extend(tev)

        # Unmatched findings -> ALWAYS INCONCLUSIVE in v0.6.3 (no per-file scan manifest)
        has_unmatched_absence = bool(still_unmatched_b or still_unmatched_t)
        if has_unmatched_absence:
            limitations.append(
                ReportLimitation(
                    code="NO_PER_FILE_MANIFEST",
                    message="Per-file scan manifests are not persisted in v0.6.3; unmatched findings cannot be classified as NEW or RESOLVED.",
                )
            )

        for t in still_unmatched_t:
            reason = self._absence_reason_for_side(
                agent_id=t.agent_id,
                side_label="BASELINE",
                side_status=b_status,
                side_selected=b_selected,
                side_agent_statuses=b_statuses,
                side_cov_diag_agents=b_cov_diag_agents,
                modes_match=(b_mode == t_mode),
                configs_match=configs_compatible,
                exclusion_status=exclusion_status,
            )
            comparison_items.append(
                self._make_unmatched_item(
                    baseline_finding=None,
                    target_finding=t,
                    match_strength=ComparisonMatchStrength.NONE,
                    reason=reason,
                    candidate_ids=[],
                )
            )

        for b in still_unmatched_b:
            reason = self._absence_reason_for_side(
                agent_id=b.agent_id,
                side_label="TARGET",
                side_status=t_status,
                side_selected=t_selected,
                side_agent_statuses=t_statuses,
                side_cov_diag_agents=t_cov_diag_agents,
                modes_match=(b_mode == t_mode),
                configs_match=configs_compatible,
                exclusion_status=exclusion_status,
            )
            comparison_items.append(
                self._make_unmatched_item(
                    baseline_finding=b,
                    target_finding=None,
                    match_strength=ComparisonMatchStrength.NONE,
                    reason=reason,
                    candidate_ids=[],
                )
            )

        # Deterministic sort of all comparison items
        comparison_items.sort(key=self._comparison_item_sort_key)

        # Complete comparison summary counts (unfiltered)
        counts_by_cls: dict[str, int] = {c.value: 0 for c in ComparisonClassification}
        triage_changed_count = 0
        for item in comparison_items:
            counts_by_cls[item.classification.value] += 1
            if item.triage_changed:
                triage_changed_count += 1

        summary = _call_safe(
            _construct_model,
            ComparisonSummaryCounts,
            "comparison summary",
            new=counts_by_cls[ComparisonClassification.NEW.value],
            persistent=counts_by_cls[ComparisonClassification.PERSISTENT.value],
            changed=counts_by_cls[ComparisonClassification.CHANGED.value],
            resolved=counts_by_cls[ComparisonClassification.RESOLVED.value],
            inconclusive=counts_by_cls[ComparisonClassification.INCONCLUSIVE.value],
            total=len(comparison_items),
            triage_changed_count=triage_changed_count,
        )

        # Apply optional filters and pagination to items only (summary stays complete)
        filtered_items = comparison_items
        if inputs.classification_filter is not None:
            filtered_items = [i for i in filtered_items if i.classification == inputs.classification_filter]
        if inputs.severity_filter is not None:
            filtered_items = [
                i for i in filtered_items if self._effective_severity(i) == inputs.severity_filter
            ]
        if inputs.agent_id_filter is not None:
            filtered_items = [i for i in filtered_items if i.agent_id == inputs.agent_id_filter]

        total_filtered = len(filtered_items)
        page_slice = filtered_items[inputs.offset : inputs.offset + inputs.limit]
        items_page = _call_safe(
            _construct_model,
            PaginatedComparisonItemsPage,
            "comparison items page",
            items=page_slice,
            total=total_filtered,
            limit=inputs.limit,
            offset=inputs.offset,
            has_more=(inputs.offset + len(page_slice)) < total_filtered,
        )

        # Deterministic multiset diagnostic comparison
        diag_comparison = self._compare_diagnostics(b_diags, t_diags)

        # Deduplicate, redact, and deterministically sort limitations
        seen_lim: set[tuple[str, str | None, str]] = set()
        safe_limitations: list[ReportLimitation] = []
        for lim in limitations:
            key = (lim.code[:64], lim.agent_id[:64] if lim.agent_id else None, lim.message)
            if key in seen_lim:
                continue
            seen_lim.add(key)
            safe_limitations.append(
                _call_safe(
                    _construct_model,
                    ReportLimitation,
                    "limitation",
                    code=_call_safe(_parse_non_empty_str, lim.code, max_length=64, field_name="limitation.code"),
                    message=_call_safe(
                        _redact_required,
                        lim.message,
                        max_length=MAX_LIMITATION_MESSAGE_CHARS,
                        field_name="limitation.message",
                    ),
                    agent_id=lim.agent_id[:64] if lim.agent_id else None,
                )
            )
            if len(safe_limitations) >= MAX_REPORT_LIMITATIONS:
                break
        safe_limitations.sort(key=lambda item: (item.code, item.agent_id or "", item.message))

        project_ref = _call_safe(
            _construct_model,
            AuditReportProjectRef,
            "project",
            project_id=project_uuid,
            name=_call_safe(_redact_required, project.name, max_length=MAX_PROJECT_NAME_CHARS, field_name="project.name"),
            access_mode=access_mode,
        )
        baseline_ref = _call_safe(
            _construct_model,
            ComparisonSessionRef,
            "baseline session",
            session_id=baseline_uuid,
            status=b_status,
            analysis_mode=b_mode,
            source_revision=baseline.source_revision,
            snapshot_id=baseline.snapshot_id,
            files_scanned=_call_safe(
                _parse_non_negative_int, baseline.files_scanned, "baseline_session.files_scanned", allow_none_as_zero=True
            ),
            bytes_scanned=_call_safe(
                _parse_non_negative_int, baseline.bytes_scanned, "baseline_session.bytes_scanned", allow_none_as_zero=True
            ),
            findings_count=len(b_findings),
            started_at=b_started,
            completed_at=b_completed,
        )
        target_ref = _call_safe(
            _construct_model,
            ComparisonSessionRef,
            "target session",
            session_id=target_uuid,
            status=t_status,
            analysis_mode=t_mode,
            source_revision=target.source_revision,
            snapshot_id=target.snapshot_id,
            files_scanned=_call_safe(
                _parse_non_negative_int, target.files_scanned, "target_session.files_scanned", allow_none_as_zero=True
            ),
            bytes_scanned=_call_safe(
                _parse_non_negative_int, target.bytes_scanned, "target_session.bytes_scanned", allow_none_as_zero=True
            ),
            findings_count=len(t_findings),
            started_at=t_started,
            completed_at=t_completed,
        )

        gen_ts = (
            _call_safe(_require_utc_timestamp, inputs.generated_at, "generated_at")
            if inputs.generated_at is not None
            else _utc_now()
        )

        return _call_safe(
            _construct_model,
            AuditComparisonResponse,
            "audit comparison",
            comparison_schema_version=COMPARISON_SCHEMA_VERSION,
            project=project_ref,
            baseline_session=baseline_ref,
            target_session=target_ref,
            revision_changed=(baseline.source_revision != target.source_revision),
            snapshot_changed=(baseline.snapshot_id != target.snapshot_id),
            config_compatible=config_compatible,
            exclusion_config_status=exclusion_status,
            agent_coverage_diff=agent_coverage_diff,
            summary=summary,
            items=items_page,
            diagnostics_comparison=diag_comparison,
            limitations=safe_limitations,
            generated_at=gen_ts,
        )

    @staticmethod
    def _classify_matched_pair(
        b: AuditFindingResponse,
        t: AuditFindingResponse,
        *,
        match_strength: ComparisonMatchStrength,
    ) -> ComparisonFindingItem:
        technical_changes: list[str] = []
        if b.severity != t.severity:
            technical_changes.append("severity")
        if b.classification != t.classification:
            technical_changes.append("classification")
        if b.verification_status != t.verification_status:
            technical_changes.append("verification_status")
        if b.rule_version != t.rule_version:
            technical_changes.append("rule_version")
        if b.line_start != t.line_start:
            technical_changes.append("line_start")
        if b.line_end != t.line_end:
            technical_changes.append("line_end")
        if _normalize_evidence(b.evidence) != _normalize_evidence(t.evidence):
            technical_changes.append("evidence")

        metadata_changes: list[str] = []
        if b.title != t.title:
            metadata_changes.append("title")
        if b.description != t.description:
            metadata_changes.append("description")
        if b.suggested_fix != t.suggested_fix:
            metadata_changes.append("suggested_fix")

        triage_changed = (
            b.finding_status != t.finding_status
            or b.false_positive_reason != t.false_positive_reason
        )

        classification = (
            ComparisonClassification.CHANGED
            if (technical_changes or metadata_changes)
            else ComparisonClassification.PERSISTENT
        )

        return _call_safe(
            _construct_model,
            ComparisonFindingItem,
            "comparison item",
            classification=classification,
            match_strength=match_strength,
            agent_id=t.agent_id,
            rule_id=t.rule_id,
            source_path=t.source_path,
            baseline_finding=b,
            target_finding=t,
            technical_changed_fields=technical_changes,
            metadata_changed_fields=metadata_changes,
            triage_changed=triage_changed,
            baseline_finding_status=b.finding_status,
            target_finding_status=t.finding_status,
            inconclusive_reason=None,
            candidate_finding_ids=[],
        )

    @staticmethod
    def _make_unmatched_item(
        *,
        baseline_finding: AuditFindingResponse | None,
        target_finding: AuditFindingResponse | None,
        match_strength: ComparisonMatchStrength,
        reason: str,
        candidate_ids: list[UUID],
    ) -> ComparisonFindingItem:
        ref = target_finding or baseline_finding
        if ref is None:
            raise ComparisonError(
                "COMPARISON_DATA_CORRUPTED",
                "Comparison item is missing required finding reference.",
                http_status=500,
            )
        return _call_safe(
            _construct_model,
            ComparisonFindingItem,
            "comparison item",
            classification=ComparisonClassification.INCONCLUSIVE,
            match_strength=match_strength,
            agent_id=ref.agent_id,
            rule_id=ref.rule_id,
            source_path=ref.source_path,
            baseline_finding=baseline_finding,
            target_finding=target_finding,
            technical_changed_fields=[],
            metadata_changed_fields=[],
            triage_changed=False,
            baseline_finding_status=baseline_finding.finding_status if baseline_finding else None,
            target_finding_status=target_finding.finding_status if target_finding else None,
            inconclusive_reason=reason,
            candidate_finding_ids=candidate_ids,
        )

    @staticmethod
    def _absence_reason_for_side(
        *,
        agent_id: str,
        side_label: str,
        side_status: AuditSessionStatus,
        side_selected: list[str],
        side_agent_statuses: dict[str, str],
        side_cov_diag_agents: set[str],
        modes_match: bool,
        configs_match: bool,
        exclusion_status: ExclusionConfigEquivalence,
    ) -> str:
        if side_status != AuditSessionStatus.COMPLETED:
            return f"{side_label}_SESSION_INCOMPLETE"
        st = side_agent_statuses.get(agent_id, "not_run")
        if agent_id not in side_selected and st == "not_run":
            return f"AGENT_OMITTED_IN_{side_label}"
        if st != "completed":
            return f"AGENT_INCOMPLETE_IN_{side_label}"
        if not modes_match:
            return "INCOMPATIBLE_ANALYSIS_MODE"
        if not configs_match:
            return "INCOMPATIBLE_AUDIT_CONFIG"
        if exclusion_status != ExclusionConfigEquivalence.STABLE:
            return "EXCLUSION_CONFIG_UNVERIFIABLE"
        if agent_id in side_cov_diag_agents:
            return f"{side_label}_COVERAGE_DIAGNOSTICS"
        return "NO_PER_FILE_MANIFEST"

    @staticmethod
    def _effective_severity(item: ComparisonFindingItem) -> FindingSeverity:
        if item.target_finding is not None:
            return item.target_finding.severity
        if item.baseline_finding is None:
            raise ComparisonError(
                "COMPARISON_DATA_CORRUPTED",
                "Comparison item is missing required finding reference.",
                http_status=500,
            )
        return item.baseline_finding.severity

    @classmethod
    def _comparison_item_sort_key(cls, item: ComparisonFindingItem) -> tuple:
        sev = cls._effective_severity(item)
        ref = item.target_finding or item.baseline_finding
        if ref is None:
            raise ComparisonError(
                "COMPARISON_DATA_CORRUPTED",
                "Comparison item is missing required finding reference.",
                http_status=500,
            )
        return (
            _CLASSIFICATION_RANK[item.classification.value],
            _SEVERITY_RANK[sev.value],
            item.agent_id,
            item.rule_id,
            _normalize_source_path(item.source_path),
            ref.line_start or 0,
            str(item.baseline_finding.finding_id) if item.baseline_finding else "",
            str(item.target_finding.finding_id) if item.target_finding else "",
        )

    @staticmethod
    def _compare_diagnostics(
        b_diags: list[AuditDiagnosticResponse],
        t_diags: list[AuditDiagnosticResponse],
    ) -> DiagnosticComparisonSummary:
        def _dkey(d: AuditDiagnosticResponse) -> tuple[str, str, str, str]:
            norm_path = _normalize_source_path(d.source_path) if d.source_path else ""
            return (d.agent_id, d.diagnostic_code, norm_path, d.diagnostic_severity.value)

        b_groups: dict[tuple[str, str, str, str], list[AuditDiagnosticResponse]] = defaultdict(list)
        for d in b_diags:
            b_groups[_dkey(d)].append(d)
        t_groups: dict[tuple[str, str, str, str], list[AuditDiagnosticResponse]] = defaultdict(list)
        for d in t_diags:
            t_groups[_dkey(d)].append(d)

        groups_out: list[DiagnosticComparisonGroup] = []
        only_b: list[AuditDiagnosticResponse] = []
        only_t: list[AuditDiagnosticResponse] = []
        both_pairs: list[DiagnosticComparisonPair] = []

        all_keys = sorted(
            set(b_groups.keys()) | set(t_groups.keys()),
            key=lambda k: (_DIAG_SEVERITY_RANK[k[3]], k[0], k[1], k[2]),
        )
        for key in all_keys:
            blist = sorted(b_groups.get(key, []), key=lambda d: (d.created_at, str(d.diagnostic_id)))
            tlist = sorted(t_groups.get(key, []), key=lambda d: (d.created_at, str(d.diagnostic_id)))
            shared = min(len(blist), len(tlist))
            for idx in range(shared):
                both_pairs.append(
                    _call_safe(
                        _construct_model,
                        DiagnosticComparisonPair,
                        "diagnostic comparison pair",
                        baseline_diagnostic=blist[idx],
                        target_diagnostic=tlist[idx],
                    )
                )
            only_b.extend(blist[shared:])
            only_t.extend(tlist[shared:])
            groups_out.append(
                _call_safe(
                    _construct_model,
                    DiagnosticComparisonGroup,
                    "diagnostic comparison group",
                    agent_id=key[0],
                    diagnostic_code=key[1],
                    diagnostic_severity=DiagnosticSeverity(key[3]),
                    source_path=key[2] or None,
                    baseline_count=len(blist),
                    target_count=len(tlist),
                    shared_count=shared,
                    only_in_baseline_count=len(blist) - shared,
                    only_in_target_count=len(tlist) - shared,
                )
            )

        return _call_safe(
            _construct_model,
            DiagnosticComparisonSummary,
            "diagnostic comparison summary",
            only_in_baseline_count=len(only_b),
            only_in_target_count=len(only_t),
            present_in_both_count=len(both_pairs),
            groups=groups_out,
            only_in_baseline=only_b,
            only_in_target=only_t,
            present_in_both=both_pairs,
        )


class AuditComparisonService:
    """Read-only, owner-scoped service that loads bounded session records and runs AuditComparisonEngine."""

    def __init__(self, *, engine: AuditComparisonEngine | None = None) -> None:
        self._engine = engine or AuditComparisonEngine()

    async def compare_sessions(
        self,
        db: AsyncSession,
        *,
        user_id: str,
        baseline_session_id: str,
        target_session_id: str,
        limit: int = DEFAULT_PAGE_LIMIT,
        offset: int = 0,
        classification: ComparisonClassification | None = None,
        severity: FindingSeverity | None = None,
        agent_id: str | None = None,
        generated_at: datetime | None = None,
    ) -> AuditComparisonResponse:
        if limit < 1 or limit > MAX_PAGE_LIMIT or offset < 0:
            raise ComparisonError(
                "INVALID_PAGINATION",
                f"Pagination limit must be between 1 and {MAX_PAGE_LIMIT} and offset must be non-negative.",
                http_status=400,
            )

        if baseline_session_id == target_session_id:
            raise ComparisonError(
                "IDENTICAL_SESSION_COMPARISON",
                "Baseline and target audit sessions must be distinct.",
                http_status=400,
            )

        baseline = (
            await db.execute(
                select(AuditSession).where(
                    AuditSession.id == baseline_session_id,
                    AuditSession.user_id == user_id,
                )
            )
        ).scalar_one_or_none()
        target = (
            await db.execute(
                select(AuditSession).where(
                    AuditSession.id == target_session_id,
                    AuditSession.user_id == user_id,
                )
            )
        ).scalar_one_or_none()
        if baseline is None or target is None:
            raise ComparisonError("SESSION_NOT_FOUND", "Audit session not found.", http_status=404)

        if str(baseline.project_id) != str(target.project_id):
            raise ComparisonError(
                "CROSS_PROJECT_COMPARISON_DENIED",
                "Audit sessions must belong to the same engineering project.",
                http_status=400,
            )

        project = (
            await db.execute(
                select(EngineeringProject).where(
                    EngineeringProject.id == baseline.project_id,
                    EngineeringProject.user_id == user_id,
                )
            )
        ).scalar_one_or_none()
        if project is None:
            raise ComparisonError("SESSION_NOT_FOUND", "Audit session not found.", http_status=404)

        b_status = _call_safe(_parse_enum, AuditSessionStatus, baseline.status, "baseline_session.status")
        t_status = _call_safe(_parse_enum, AuditSessionStatus, target.status, "target_session.status")
        if b_status.value not in _TERMINAL_SESSION_STATUSES or t_status.value not in _TERMINAL_SESSION_STATUSES:
            raise ComparisonError(
                "SESSION_NOT_TERMINAL",
                "Audit comparison requires both baseline and target sessions to be in terminal states.",
                http_status=409,
            )

        # Bounded SQL loads (never load unbounded collections)
        b_findings = (
            await db.execute(
                select(AuditFinding)
                .where(
                    AuditFinding.session_id == baseline.id,
                    AuditFinding.project_id == project.id,
                    AuditFinding.user_id == user_id,
                )
                .order_by(AuditFinding.id.asc())
                .limit(MAX_FINDINGS_PER_SESSION + 1)
            )
        ).scalars().all()
        t_findings = (
            await db.execute(
                select(AuditFinding)
                .where(
                    AuditFinding.session_id == target.id,
                    AuditFinding.project_id == project.id,
                    AuditFinding.user_id == user_id,
                )
                .order_by(AuditFinding.id.asc())
                .limit(MAX_FINDINGS_PER_SESSION + 1)
            )
        ).scalars().all()
        if len(b_findings) > MAX_FINDINGS_PER_SESSION or len(t_findings) > MAX_FINDINGS_PER_SESSION:
            raise ComparisonError(
                "COMPARISON_LIMIT_EXCEEDED",
                f"Session exceeds maximum supported findings limit ({MAX_FINDINGS_PER_SESSION}) for comparison.",
                http_status=500,
            )

        b_diags = (
            await db.execute(
                select(AuditDiagnosticRecord)
                .where(
                    AuditDiagnosticRecord.session_id == baseline.id,
                    AuditDiagnosticRecord.project_id == project.id,
                    AuditDiagnosticRecord.user_id == user_id,
                )
                .order_by(AuditDiagnosticRecord.id.asc())
                .limit(MAX_DIAGNOSTICS_PER_SESSION + 1)
            )
        ).scalars().all()
        t_diags = (
            await db.execute(
                select(AuditDiagnosticRecord)
                .where(
                    AuditDiagnosticRecord.session_id == target.id,
                    AuditDiagnosticRecord.project_id == project.id,
                    AuditDiagnosticRecord.user_id == user_id,
                )
                .order_by(AuditDiagnosticRecord.id.asc())
                .limit(MAX_DIAGNOSTICS_PER_SESSION + 1)
            )
        ).scalars().all()
        if len(b_diags) > MAX_DIAGNOSTICS_PER_SESSION or len(t_diags) > MAX_DIAGNOSTICS_PER_SESSION:
            raise ComparisonError(
                "COMPARISON_LIMIT_EXCEEDED",
                f"Session exceeds maximum supported diagnostics limit ({MAX_DIAGNOSTICS_PER_SESSION}) for comparison.",
                http_status=500,
            )

        return self._engine.compare(
            AuditComparisonInputs(
                project=project,
                baseline_session=baseline,
                target_session=target,
                baseline_findings=b_findings,
                target_findings=t_findings,
                baseline_diagnostics=b_diags,
                target_diagnostics=t_diags,
                limit=limit,
                offset=offset,
                classification_filter=classification,
                severity_filter=severity,
                agent_id_filter=agent_id,
                generated_at=generated_at,
            )
        )
