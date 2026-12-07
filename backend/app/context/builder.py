import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from app.context.conversation_context import ConversationContextManager
from app.context.memory_retrieval import MemoryRetrievalService, estimate_tokens
from app.context.user_context import UserContextManager
from app.core.security import AuthenticatedPrincipal

_WS_RE = re.compile(r"\s+")


def _fingerprint(text: str) -> str:
    normalized = _WS_RE.sub(" ", (text or "").strip().lower())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:24]


@dataclass(frozen=True)
class BuiltContext:
    user_context: dict[str, Any] = field(default_factory=dict)
    conversation_context: list[dict[str, Any]] = field(default_factory=list)
    memory_context: list[dict[str, Any]] = field(default_factory=list)
    resolved_entities: list[dict[str, Any]] = field(default_factory=list)
    trust_metadata: list[dict[str, Any]] = field(default_factory=list)
    budget_used: int = 0
    budget_limit: int = 1800
    followup_hint: dict[str, Any] | None = None
    selection_metadata: dict[str, Any] = field(default_factory=dict)


class ContextBuilder:
    def __init__(
        self,
        db: AsyncSession,
        *,
        user_manager: UserContextManager | None = None,
        conversation_manager: ConversationContextManager | None = None,
        memory_service: MemoryRetrievalService | None = None,
    ) -> None:
        self.user_manager = user_manager or UserContextManager(db)
        self.conversation_manager = conversation_manager or ConversationContextManager(db)
        self.memory_service = memory_service or MemoryRetrievalService(db)

    async def build(
        self,
        *,
        principal: AuthenticatedPrincipal,
        instruction: str,
        conversation_id: UUID | str | None = None,
        session_data: dict[str, Any] | None = None,
        resolved_entities: list[dict[str, Any]] | None = None,
        total_budget: int = 1800,
        user_budget: int = 300,
        conversation_budget: int = 700,
        memory_budget: int = 800,
        memory_limit: int = 5,
        max_turns: int = 6,
    ) -> BuiltContext:
        budget_used = 0
        trust_metadata: list[dict[str, Any]] = []
        seen_fingerprints: set[str] = set()
        deduplicated_count = 0
        budget_dropped_count = 0

        # 1. Authorized user context
        effective_user_budget = min(user_budget, total_budget)
        user_snap = await self.user_manager.load(
            principal=principal,
            instruction=instruction,
            session_data=session_data,
            token_budget=effective_user_budget,
        )
        user_context: dict[str, Any] = {}
        if user_snap.stable_profile or user_snap.session_context:
            if budget_used + user_snap.estimated_tokens <= total_budget:
                user_context = {
                    "stable_profile": user_snap.stable_profile,
                    "session_context": user_snap.session_context,
                }
                budget_used += user_snap.estimated_tokens
                trust_metadata.append(
                    {
                        "section": "user_context",
                        "source": user_snap.source,
                        "trust_level": user_snap.trust_level,
                        "timestamp": user_snap.updated_at,
                    }
                )
            else:
                budget_dropped_count += 1

        # 2. Authorized bounded conversation turns
        remaining_for_conv = min(conversation_budget, max(0, total_budget - budget_used))
        turns = await self.conversation_manager.get_recent_turns(
            principal=principal,
            conversation_id=conversation_id,
            max_turns=max_turns,
            token_budget=remaining_for_conv,
        )
        followup = self.conversation_manager.analyze_followup(
            instruction=instruction,
            turns=turns,
        )

        conversation_context: list[dict[str, Any]] = []
        for turn in turns:
            fp = _fingerprint(f"{turn.role}:{turn.content}")
            if fp in seen_fingerprints:
                deduplicated_count += 1
                continue
            if budget_used + turn.estimated_tokens > total_budget:
                budget_dropped_count += 1
                continue
            seen_fingerprints.add(fp)
            budget_used += turn.estimated_tokens
            conversation_context.append(
                {
                    "id": turn.id,
                    "role": turn.role,
                    "content": turn.content,
                    "source": turn.source,
                    "trust_level": turn.trust_level,
                    "timestamp": turn.created_at,
                }
            )
            trust_metadata.append(
                {
                    "section": "conversation_context",
                    "item_id": turn.id,
                    "source": turn.source,
                    "trust_level": turn.trust_level,
                    "timestamp": turn.created_at,
                }
            )

        # 3. Authorized bounded memory candidates
        remaining_for_mem = min(memory_budget, max(0, total_budget - budget_used))
        candidates = await self.memory_service.retrieve(
            principal=principal,
            query=instruction,
            conversation_id=str(conversation_id) if conversation_id else None,
            limit=memory_limit,
            token_budget=remaining_for_mem,
        )

        memory_context: list[dict[str, Any]] = []
        for cand in candidates:
            fp = _fingerprint(f"{cand.title}:{cand.content}")
            if fp in seen_fingerprints:
                deduplicated_count += 1
                continue
            if budget_used + cand.estimated_tokens > total_budget:
                budget_dropped_count += 1
                continue
            seen_fingerprints.add(fp)
            budget_used += cand.estimated_tokens
            ts = cand.updated_at.isoformat()
            memory_context.append(
                {
                    "id": cand.id,
                    "title": cand.title,
                    "content": cand.content,
                    "category": cand.category,
                    "tags": list(cand.tags),
                    "source": cand.source,
                    "trust_level": cand.trust_level,
                    "timestamp": ts,
                }
            )
            trust_metadata.append(
                {
                    "section": "memory_context",
                    "item_id": cand.id,
                    "source": cand.source,
                    "trust_level": cand.trust_level,
                    "timestamp": ts,
                }
            )

        # 4. Pre-resolved authorized entities (used by ContactAliasResolver in PR 7)
        safe_entities: list[dict[str, Any]] = []
        for entity in resolved_entities or []:
            est = estimate_tokens(json.dumps(entity, sort_keys=True))
            if budget_used + est > total_budget:
                budget_dropped_count += 1
                continue
            budget_used += est
            safe_entities.append(entity)
            trust_metadata.append(
                {
                    "section": "resolved_entities",
                    "source": str(entity.get("source", "authorized_entity")),
                    "trust_level": str(entity.get("trust_level", "untrusted_entity_data")),
                    "timestamp": str(entity.get("timestamp", "")),
                }
            )

        followup_dict: dict[str, Any] | None = None
        if followup.has_followup_reference:
            followup_dict = {
                "referenced_phrase": followup.referenced_phrase,
                "candidate_files": list(followup.candidate_files),
                "candidate_phones": list(followup.candidate_phones),
                "needs_clarification": followup.needs_clarification,
                "reason": followup.reason,
            }

        selection_metadata = {
            "has_user_context": bool(user_context),
            "conversation_turns_included": len(conversation_context),
            "memories_included": len(memory_context),
            "resolved_entities_included": len(safe_entities),
            "deduplicated_items": deduplicated_count,
            "budget_dropped_items": budget_dropped_count,
            "budget_used": budget_used,
            "budget_limit": total_budget,
            "followup_needs_clarification": followup.needs_clarification,
        }

        return BuiltContext(
            user_context=user_context,
            conversation_context=conversation_context,
            memory_context=memory_context,
            resolved_entities=safe_entities,
            trust_metadata=trust_metadata,
            budget_used=budget_used,
            budget_limit=total_budget,
            followup_hint=followup_dict,
            selection_metadata=selection_metadata,
        )
