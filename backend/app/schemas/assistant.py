from enum import StrEnum
from uuid import UUID
from pydantic import BaseModel, Field

from app.assistant.intent import IntentClassification
from app.schemas.task import TaskResponse


class AssistantTurnMode(StrEnum):
    DIRECT_REPLY = "direct_reply"
    TASK = "task"
    CLARIFICATION = "clarification"
    REFUSAL = "refusal"
    RESERVED_INFO = "reserved_info"


class AssistantTurnRequest(BaseModel):
    message: str = Field(min_length=1, max_length=8000)
    input_mode: str = "text"
    language: str | None = None
    execution_mode: str = "supervised"
    conversation_id: UUID | None = None


class AssistantTurnResponse(BaseModel):
    mode: AssistantTurnMode
    reply: str
    intent: IntentClassification
    conversation_id: UUID | None = None
    task: TaskResponse | None = None
    recent_tasks: list[TaskResponse] | None = None
