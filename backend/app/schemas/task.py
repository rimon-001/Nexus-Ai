from datetime import datetime
from enum import StrEnum
from uuid import UUID
from pydantic import BaseModel, Field


class TaskStatus(StrEnum):
    RECEIVED = "received"
    UNDERSTANDING = "understanding"
    PLANNING = "planning"
    VALIDATING = "validating"
    AWAITING_APPROVAL = "awaiting_approval"
    READY = "ready"
    EXECUTING = "executing"
    VERIFYING = "verifying"
    COMPLETED = "completed"
    PARTIALLY_COMPLETED = "partially_completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class StepStatus(StrEnum):
    PENDING = "pending"
    BLOCKED = "blocked"
    READY = "ready"
    AWAITING_APPROVAL = "awaiting_approval"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    RESTRICTED = "restricted"


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    INVALIDATED = "invalidated"


class TaskCreate(BaseModel):
    instruction: str = Field(min_length=1, max_length=8000)
    input_mode: str = "text"
    language: str | None = None
    execution_mode: str = "supervised"


class TaskResponse(BaseModel):
    task_id: UUID
    status: TaskStatus
    objective: str | None = None
    created_at: datetime


class TaskStepResponse(BaseModel):
    step_id: UUID
    step_key: str
    description: str
    tool_id: str
    status: StepStatus
    risk_level: RiskLevel
    verification_status: str | None = None
    error_code: str | None = None


class TaskEventResponse(BaseModel):
    event_id: UUID
    event_type: str
    actor: str
    details: dict
    created_at: datetime
