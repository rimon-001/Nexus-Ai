import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.context.memory_retrieval import estimate_tokens
from app.core.security import AuthenticatedPrincipal
from app.db.models.conversation import (
    Conversation,
    ConversationMessage,
    MessageRole,
    ROLE_DEFAULT_TRUST,
    utc_now,
)

_FOLLOWUP_RE = re.compile(
    r"\b(that file|the file|this file|previous task|last task|that note|the note|"
    r"append to it|save it|send it|text him|text her|text them|call him|call her|call them|"
    r"delete it|overwrite it)\b",
    re.IGNORECASE,
)
_CONSEQUENTIAL_RE = re.compile(
    r"\b(call|sms|text|message|send|delete|remove|overwrite|email)\b",
    re.IGNORECASE,
)
_FILENAME_RE = re.compile(r"\b[\w./-]+\.(?:txt|md|json|py|csv|log|yaml|yml)\b", re.IGNORECASE)
_PHONE_RE = re.compile(r"\+?\d[\d\s-]{6,16}\d")


def _as_iso(dt: datetime | None) -> str:
    if dt is None:
        return datetime.now(timezone.utc).isoformat()
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.astimezone(timezone.utc).isoformat()


@dataclass(frozen=True)
class ConversationTurn:
    id: str
    role: str
    content: str
    trust_level: str
    source: str
    created_at: str
    estimated_tokens: int


@dataclass(frozen=True)
class FollowUpHint:
    has_followup_reference: bool = False
    referenced_phrase: str | None = None
    candidate_files: tuple[str, ...] = field(default_factory=tuple)
    candidate_phones: tuple[str, ...] = field(default_factory=tuple)
    needs_clarification: bool = False
    reason: str | None = None


class ConversationContextManager:
    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def resolve_conversation(
        self,
        *,
        principal: AuthenticatedPrincipal,
        conversation_id: UUID | str | None,
        create_if_missing: bool = False,
        title: str | None = None,
    ) -> Conversation | None:
        if not principal or not principal.user_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "UNAUTHORIZED", "message": "Missing authenticated principal."},
            )

        if conversation_id is None:
            if not create_if_missing:
                return None
            conv = Conversation(
                owner_user_id=principal.user_id,
                title=(title[:200].strip() if title else None),
            )
            self.db.add(conv)
            await self.db.flush()
            return conv

        res = await self.db.execute(
            select(Conversation).where(
                Conversation.id == str(conversation_id),
                Conversation.owner_user_id == principal.user_id,
                Conversation.deleted_at.is_(None),
            )
        )
        conv = res.scalar_one_or_none()
        if conv is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "CONVERSATION_NOT_FOUND", "message": "Conversation not found."},
            )
        return conv

    async def append_message(
        self,
        *,
        principal: AuthenticatedPrincipal,
        conversation_id: UUID | str,
        role: MessageRole | str,
        content: str,
        trust_level: str | None = None,
        metadata: dict[str, Any] | None = None,
        commit: bool = False,
    ) -> ConversationMessage:
        conv = await self.resolve_conversation(
            principal=principal,
            conversation_id=conversation_id,
            create_if_missing=False,
        )
        assert conv is not None

        role_val = role.value if isinstance(role, MessageRole) else str(role)
        resolved_trust = trust_level or ROLE_DEFAULT_TRUST.get(role_val, "untrusted_external")
        clean_content = (content or "").strip()
        if len(clean_content) > 4000:
            clean_content = clean_content[:3997] + "..."

        msg = ConversationMessage(
            conversation_id=conv.id,
            owner_user_id=principal.user_id,
            role=role_val,
            content=clean_content,
            trust_level=resolved_trust,
            metadata_json=metadata or {},
            created_at=utc_now(),
        )
        conv.updated_at = utc_now()
        self.db.add(msg)
        if commit:
            await self.db.commit()
            await self.db.refresh(msg)
        else:
            await self.db.flush()
        return msg

    async def get_recent_turns(
        self,
        *,
        principal: AuthenticatedPrincipal,
        conversation_id: UUID | str | None,
        max_turns: int = 6,
        token_budget: int = 700,
    ) -> list[ConversationTurn]:
        if conversation_id is None or max_turns <= 0 or token_budget <= 0:
            return []

        conv = await self.resolve_conversation(
            principal=principal,
            conversation_id=conversation_id,
            create_if_missing=False,
        )
        assert conv is not None

        capped_turns = min(max_turns, 20)
        res = await self.db.execute(
            select(ConversationMessage)
            .where(
                ConversationMessage.conversation_id == conv.id,
                ConversationMessage.owner_user_id == principal.user_id,
            )
            .order_by(ConversationMessage.created_at.desc(), ConversationMessage.id.desc())
            .limit(capped_turns)
        )
        rows = list(res.scalars().all())

        # Select newest turns that fit inside token_budget, then return chronologically
        selected_newest_first: list[ConversationTurn] = []
        used_tokens = 0
        for row in rows:
            content = row.content
            est = estimate_tokens(f"{row.role}: {content}")
            if used_tokens + est > token_budget:
                remaining_chars = max(0, (token_budget - used_tokens) * 4 - len(row.role) - 10)
                if remaining_chars >= 40:
                    content = content[:remaining_chars].rstrip() + "..."
                    est = estimate_tokens(f"{row.role}: {content}")
                else:
                    break
            used_tokens += est
            source = f"conversation:{row.role}"
            selected_newest_first.append(
                ConversationTurn(
                    id=row.id,
                    role=row.role,
                    content=content,
                    trust_level=row.trust_level,
                    source=source,
                    created_at=_as_iso(row.created_at),
                    estimated_tokens=est,
                )
            )

        selected_newest_first.reverse()
        return selected_newest_first

    def analyze_followup(
        self,
        *,
        instruction: str,
        turns: list[ConversationTurn],
    ) -> FollowUpHint:
        match = _FOLLOWUP_RE.search(instruction or "")
        if not match:
            return FollowUpHint(has_followup_reference=False)

        phrase = match.group(0).lower()
        files: list[str] = []
        phones: list[str] = []
        for turn in turns:
            for f in _FILENAME_RE.findall(turn.content):
                if f not in files:
                    files.append(f)
            for p in _PHONE_RE.findall(turn.content):
                clean = p.strip()
                if clean not in phones:
                    phones.append(clean)

        is_consequential = _CONSEQUENTIAL_RE.search(instruction or "") is not None
        needs_clarification = False
        reason: str | None = None

        if any(w in phrase for w in ("him", "her", "them", "send it")):
            if len(phones) != 1:
                needs_clarification = True
                reason = (
                    "Multiple phone recipients found in recent conversation; clarify exact recipient."
                    if len(phones) > 1
                    else "Referenced recipient is not unambiguously present in recent conversation."
                )
        elif "file" in phrase or phrase in ("delete it", "overwrite it", "append to it"):
            if len(files) != 1 and (is_consequential or len(files) == 0):
                needs_clarification = True
                reason = (
                    "Multiple files mentioned in recent conversation; clarify which file."
                    if len(files) > 1
                    else "Referenced file was not found in recent conversation history."
                )
        elif not turns and is_consequential:
            needs_clarification = True
            reason = "Follow-up reference cannot be resolved without prior conversation turns."

        return FollowUpHint(
            has_followup_reference=True,
            referenced_phrase=phrase,
            candidate_files=tuple(files[-3:]),
            candidate_phones=tuple(phones[-3:]),
            needs_clarification=needs_clarification,
            reason=reason,
        )
