from datetime import datetime
from uuid import UUID
from pydantic import BaseModel, Field


class ConversationCreate(BaseModel):
    title: str | None = Field(default=None, max_length=200)


class ConversationUpdate(BaseModel):
    title: str = Field(min_length=1, max_length=200)


class ConversationResponse(BaseModel):
    conversation_id: UUID
    title: str
    created_at: datetime
    updated_at: datetime
    message_count: int = 0


class ConversationMessageCreate(BaseModel):
    content: str = Field(min_length=1, max_length=4000)


class ConversationMessageResponse(BaseModel):
    message_id: UUID
    conversation_id: UUID
    role: str
    content: str
    trust_level: str
    created_at: datetime
