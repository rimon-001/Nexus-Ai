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
