from datetime import datetime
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
