from datetime import datetime
from typing import Literal
from enum import StrEnum
from uuid import UUID
from pydantic import BaseModel, ConfigDict, Field


class AccessMode(StrEnum):
    LOCAL_FS = "local_fs"
    LOCAL_BRIDGE = "local_bridge"


class AnalysisMode(StrEnum):
    DETERMINISTIC_LOCAL = "deterministic_local"
    LOCAL_AI = "local_ai"
    OPT_IN_CLOUD_AI = "opt_in_cloud_ai"


class AuditSessionStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIALLY_COMPLETED = "partially_completed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"
    FAILED = "failed"


class FindingClassification(StrEnum):
    CONFIRMED_VULNERABILITY = "confirmed_vulnerability"
    PROBABLE_ISSUE = "probable_issue"
    INFORMATIONAL = "informational"


class FindingSeverity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingStatus(StrEnum):
    OPEN = "open"
    TRIAGED = "triaged"
    ACCEPTED = "accepted"
    FALSE_POSITIVE = "false_positive"
    RESOLVED = "resolved"
    REOPENED = "reopened"


class FindingVerificationStatus(StrEnum):
    DETERMINISTIC_VERIFIED = "deterministic_verified"
    HEURISTIC_UNVERIFIED = "heuristic_unverified"
    AI_INFERRED = "ai_inferred"
    USER_CONFIRMED = "user_confirmed"


class DiagnosticSeverity(StrEnum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class EngineeringProjectCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=160)
    root_path: str = Field(min_length=1, max_length=1024)
    access_mode: AccessMode = AccessMode.LOCAL_FS
    default_analysis_mode: AnalysisMode = AnalysisMode.DETERMINISTIC_LOCAL
    cloud_ai_enabled: bool = False
    excluded_globs: list[str] = Field(default_factory=list, max_length=50)


class EngineeringProjectUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=160)
    default_analysis_mode: AnalysisMode | None = None
    cloud_ai_enabled: bool | None = None
    excluded_globs: list[str] | None = Field(default=None, max_length=50)


class EngineeringProjectResponse(BaseModel):
    project_id: UUID
    name: str
    root_path: str
    access_mode: AccessMode
    default_analysis_mode: AnalysisMode
    cloud_ai_enabled: bool
    excluded_globs: list[str]
    created_at: datetime
    updated_at: datetime


class AuditBudgetConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_files_listed: int = Field(default=500, ge=1, le=2000)
    max_files_read: int = Field(default=250, ge=1, le=1000)
    max_total_bytes_read: int = Field(default=4_194_304, ge=1024, le=16_777_216)


class AuditSessionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: UUID
    project_id: UUID
    analysis_mode: AnalysisMode
    source_revision: str | None = None
    snapshot_id: str | None = None
    selected_agents: list[str]
    audit_config: dict
    status: AuditSessionStatus
    agent_statuses: dict[str, str]
    files_scanned: int = Field(ge=0)
    bytes_scanned: int = Field(ge=0)
    findings_count: int = Field(ge=0)
    summary: dict
    error_code: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class AuditDiagnosticResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    diagnostic_id: UUID
    session_id: UUID
    project_id: UUID
    agent_id: str
    diagnostic_severity: DiagnosticSeverity
    diagnostic_code: str
    safe_message: str
    source_path: str | None = None
    created_at: datetime


class AuditFindingResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: UUID
    session_id: UUID
    project_id: UUID
    agent_id: str
    category: str
    rule_id: str
    rule_version: str
    fingerprint: str
    classification: FindingClassification
    severity: FindingSeverity
    confidence: float = Field(ge=0.0, le=1.0)
    verification_status: FindingVerificationStatus
    source_revision: str | None = None
    source_path: str
    line_start: int | None = None
    line_end: int | None = None
    title: str
    description: str
    evidence: str | None = None
    suggested_fix: str
    finding_status: FindingStatus
    false_positive_reason: str | None = None
    first_seen_at: datetime
    last_seen_at: datetime
    created_at: datetime
    updated_at: datetime


class FindingStatusUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_status: FindingStatus
    reason: str | None = Field(default=None, max_length=500)


class FindingStatusEventResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: UUID
    finding_id: UUID
    project_id: UUID
    previous_status: FindingStatus
    new_status: FindingStatus
    reason: str | None = None
    created_at: datetime


class AuditSessionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    selected_agents: list[str] | None = Field(default=None, min_length=1, max_length=20)
    analysis_mode: AnalysisMode = AnalysisMode.DETERMINISTIC_LOCAL
    budget: AuditBudgetConfig = Field(default_factory=AuditBudgetConfig)


class ReportCompletenessStatus(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    INCOMPLETE = "incomplete"


class AuditReportProjectRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_id: UUID
    name: str = Field(min_length=1, max_length=160)
    access_mode: AccessMode


class AgentCoverageItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1, max_length=64)
    status: str = Field(min_length=1, max_length=32)
    findings_count: int = Field(ge=0)
    diagnostics_count: int = Field(ge=0)


class ScanCoverageSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    files_scanned: int = Field(ge=0)
    bytes_scanned: int = Field(ge=0)
    total_findings: int = Field(ge=0)
    total_diagnostics: int = Field(ge=0)


class AuditReportSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    severity_counts: dict[str, int]
    classification_counts: dict[str, int]
    verification_status_counts: dict[str, int]
    finding_status_counts: dict[str, int]
    diagnostic_severity_counts: dict[str, int]
    verified_findings_count: int = Field(ge=0)
    unverified_observations_count: int = Field(ge=0)


class ReportLimitation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=1, max_length=64)
    message: str = Field(min_length=1, max_length=500)
    agent_id: str | None = Field(default=None, max_length=64)


class PaginatedFindingsPage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[AuditFindingResponse]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)
    has_more: bool


class PaginatedDiagnosticsPage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[AuditDiagnosticResponse]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)
    has_more: bool


class ReportGenerationMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    generated_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None
    attempt_count: int = Field(ge=0)


class AuditReportResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_schema_version: Literal["1.0.0"] = "1.0.0"
    session_id: UUID
    project: AuditReportProjectRef
    analysis_mode: AnalysisMode
    source_revision: str | None = None
    snapshot_id: str | None = None
    audit_config: dict
    status: AuditSessionStatus
    completeness_status: ReportCompletenessStatus
    error_code: str | None = None
    selected_agents: list[str]
    agent_statuses: dict[str, str]
    agent_coverage: list[AgentCoverageItem]
    scan_coverage: ScanCoverageSummary
    summary: AuditReportSummary
    findings: PaginatedFindingsPage
    diagnostics: PaginatedDiagnosticsPage
    limitations: list[ReportLimitation]
    generation_metadata: ReportGenerationMetadata


class ComparisonClassification(StrEnum):
    NEW = "new"
    PERSISTENT = "persistent"
    CHANGED = "changed"
    RESOLVED = "resolved"
    INCONCLUSIVE = "inconclusive"


class ComparisonMatchStrength(StrEnum):
    EXACT_FINGERPRINT = "exact_fingerprint"
    STRUCTURAL_EVIDENCE = "structural_evidence"
    AMBIGUOUS = "ambiguous"
    NONE = "none"


class ExclusionConfigEquivalence(StrEnum):
    STABLE = "stable"
    UNVERIFIED = "unverified"


class ComparisonSessionRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: UUID
    status: AuditSessionStatus
    analysis_mode: AnalysisMode
    source_revision: str | None = None
    snapshot_id: str | None = None
    files_scanned: int = Field(ge=0)
    bytes_scanned: int = Field(ge=0)
    findings_count: int = Field(ge=0)
    started_at: datetime | None = None
    completed_at: datetime | None = None


class AgentComparisonCoverage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1, max_length=64)
    baseline_status: str = Field(min_length=1, max_length=32)
    target_status: str = Field(min_length=1, max_length=32)
    baseline_findings_count: int = Field(ge=0)
    target_findings_count: int = Field(ge=0)
    limitation_codes: list[str]


class ComparisonFindingItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    classification: ComparisonClassification
    match_strength: ComparisonMatchStrength
    agent_id: str = Field(min_length=1, max_length=64)
    rule_id: str = Field(min_length=1, max_length=128)
    source_path: str = Field(min_length=1, max_length=1024)
    baseline_finding: AuditFindingResponse | None = None
    target_finding: AuditFindingResponse | None = None
    technical_changed_fields: list[str]
    metadata_changed_fields: list[str]
    triage_changed: bool
    baseline_finding_status: FindingStatus | None = None
    target_finding_status: FindingStatus | None = None
    inconclusive_reason: str | None = Field(default=None, max_length=64)
    candidate_finding_ids: list[UUID]


class DiagnosticComparisonPair(BaseModel):
    model_config = ConfigDict(extra="forbid")

    baseline_diagnostic: AuditDiagnosticResponse
    target_diagnostic: AuditDiagnosticResponse


class DiagnosticComparisonGroup(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1, max_length=64)
    diagnostic_code: str = Field(min_length=1, max_length=64)
    diagnostic_severity: DiagnosticSeverity
    source_path: str | None = Field(default=None, max_length=1024)
    baseline_count: int = Field(ge=0)
    target_count: int = Field(ge=0)
    shared_count: int = Field(ge=0)
    only_in_baseline_count: int = Field(ge=0)
    only_in_target_count: int = Field(ge=0)


class DiagnosticComparisonSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    only_in_baseline_count: int = Field(ge=0)
    only_in_target_count: int = Field(ge=0)
    present_in_both_count: int = Field(ge=0)
    groups: list[DiagnosticComparisonGroup]
    only_in_baseline: list[AuditDiagnosticResponse]
    only_in_target: list[AuditDiagnosticResponse]
    present_in_both: list[DiagnosticComparisonPair]


class ComparisonSummaryCounts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    new: int = Field(ge=0)
    persistent: int = Field(ge=0)
    changed: int = Field(ge=0)
    resolved: int = Field(ge=0)
    inconclusive: int = Field(ge=0)
    total: int = Field(ge=0)
    triage_changed_count: int = Field(ge=0)


class PaginatedComparisonItemsPage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[ComparisonFindingItem]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)
    has_more: bool


class AuditComparisonResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    comparison_schema_version: Literal["1.0.0"] = "1.0.0"
    project: AuditReportProjectRef
    baseline_session: ComparisonSessionRef
    target_session: ComparisonSessionRef
    revision_changed: bool
    snapshot_changed: bool
    config_compatible: bool
    exclusion_config_status: ExclusionConfigEquivalence
    agent_coverage_diff: list[AgentComparisonCoverage]
    summary: ComparisonSummaryCounts
    items: PaginatedComparisonItemsPage
    diagnostics_comparison: DiagnosticComparisonSummary
    limitations: list[ReportLimitation]
    generated_at: datetime
