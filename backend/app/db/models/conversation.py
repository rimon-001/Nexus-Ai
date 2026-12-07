import uuid
from datetime import datetime, timezone
from enum import StrEnum
from sqlalchemy import DateTime, ForeignKey, Index, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class MessageRole(StrEnum):
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"
    EXTERNAL = "external"


class MessageTrustLevel(StrEnum):
    USER_INPUT = "user_input"
    ASSISTANT_REPLY = "assistant_reply"
    UNTRUSTED_TOOL = "untrusted_tool"
    UNTRUSTED_EXTERNAL = "untrusted_external"


ROLE_DEFAULT_TRUST: dict[str, str] = {
    MessageRole.USER.value: MessageTrustLevel.USER_INPUT.value,
    MessageRole.ASSISTANT.value: MessageTrustLevel.ASSISTANT_REPLY.value,
    MessageRole.TOOL.value: MessageTrustLevel.UNTRUSTED_TOOL.value,
    MessageRole.EXTERNAL.value: MessageTrustLevel.UNTRUSTED_EXTERNAL.value,
}


class Conversation(Base):
    __tablename__ = "conversations"
    __table_args__ = (
        Index("ix_conversations_owner_active", "owner_user_id", "deleted_at", "updated_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    owner_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False, index=True
    )
    title: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ConversationMessage(Base):
    __tablename__ = "conversation_messages"
    __table_args__ = (
        Index("ix_conversation_messages_conv_created", "conversation_id", "created_at"),
        Index("ix_conversation_messages_owner", "owner_user_id", "conversation_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    conversation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("conversations.id"), nullable=False, index=True
    )
    owner_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False, index=True
    )
    role: Mapped[str] = mapped_column(String(24), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    trust_level: Mapped[str] = mapped_column(
        String(32), nullable=False, default=MessageTrustLevel.USER_INPUT.value
    )
    metadata_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
