from datetime import datetime
from uuid import UUID
from pydantic import BaseModel, Field

from app.db.models.memory import MemoryCategory, MemorySensitivity


class MemoryCreate(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    content: str = Field(min_length=1, max_length=10_000)
    category: MemoryCategory = MemoryCategory.EXPLICIT_NOTE
    sensitivity: MemorySensitivity | None = None
    tags: list[str] = Field(default_factory=list)
    ttl_days: int | None = Field(default=None, ge=1, le=3650)


class MemoryUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=160)
    content: str | None = Field(default=None, min_length=1, max_length=10_000)
    category: MemoryCategory | None = None
    sensitivity: MemorySensitivity | None = None
    tags: list[str] | None = None


class MemoryResponse(BaseModel):
    memory_id: UUID
    title: str
    content: str
    category: str
    sensitivity: str
    tags: list[str]
    source: str
    created_at: datetime
    updated_at: datetime
    expires_at: datetime | None = None
