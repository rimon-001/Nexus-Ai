import uuid
from datetime import datetime, timezone
from enum import StrEnum
from sqlalchemy import DateTime, ForeignKey, Index, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

DEFAULT_TEMPORARY_MEMORY_TTL_DAYS = 30


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class MemoryCategory(StrEnum):
    PREFERENCE = "preference"
    STABLE_CONTEXT = "stable_context"
    PERSON_RELATIONSHIP = "person_relationship"
    PROJECT_GOAL = "project_goal"
    ONGOING_TASK = "ongoing_task"
    TEMPORARY_FACT = "temporary_fact"
    EXPLICIT_NOTE = "explicit_note"


class MemorySensitivity(StrEnum):
    NORMAL = "normal"
    SENSITIVE = "sensitive"
    PRIVATE = "private"


class MemoryEntry(Base):
    __tablename__ = "memory_entries"
    __table_args__ = (
        Index("ix_memory_entries_owner_active", "owner_user_id", "deleted_at", "expires_at"),
        Index("ix_memory_entries_owner_category", "owner_user_id", "category"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    owner_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(
        String(32), nullable=False, default=MemoryCategory.EXPLICIT_NOTE.value
    )
    sensitivity: Mapped[str] = mapped_column(
        String(16), nullable=False, default=MemorySensitivity.NORMAL.value
    )
    tags_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    source: Mapped[str] = mapped_column(String(64), nullable=False, default="user_note")
    legacy_key: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
