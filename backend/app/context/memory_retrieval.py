import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

from fastapi import HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import AuthenticatedPrincipal
from app.db.models.memory import (
    DEFAULT_TEMPORARY_MEMORY_TTL_DAYS,
    MemoryCategory,
    MemoryEntry,
    MemorySensitivity,
    utc_now,
)

_TOKEN_RE = re.compile(r"\w+", re.UNICODE)
_STOP_WORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "in",
    "is", "it", "me", "my", "of", "on", "or", "the", "to", "what", "with",
}
_CATEGORY_BOOST = {
    MemoryCategory.PREFERENCE.value: 0.25,
    MemoryCategory.STABLE_CONTEXT.value: 0.25,
    MemoryCategory.PROJECT_GOAL.value: 0.20,
    MemoryCategory.ONGOING_TASK.value: 0.20,
    MemoryCategory.EXPLICIT_NOTE.value: 0.15,
    MemoryCategory.PERSON_RELATIONSHIP.value: 0.10,
    MemoryCategory.TEMPORARY_FACT.value: 0.05,
}


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def _extract_tokens(text: str) -> list[str]:
    raw = [t.lower() for t in _TOKEN_RE.findall(text)]
    filtered = [t for t in raw if len(t) > 1 and t not in _STOP_WORDS]
    return filtered or [t for t in raw if t]


@dataclass(frozen=True)
class MemoryCandidate:
    id: str
    title: str
    content: str
    category: str
    sensitivity: str
    tags: tuple[str, ...]
    source: str
    trust_level: str
    score: float
    estimated_tokens: int
    created_at: datetime
    updated_at: datetime
    expires_at: datetime | None = None


class MemoryService:
    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def create_entry(
        self,
        *,
        principal: AuthenticatedPrincipal,
        title: str,
        content: str,
        tags: Iterable[str] = (),
        category: MemoryCategory = MemoryCategory.EXPLICIT_NOTE,
        sensitivity: MemorySensitivity | None = None,
        source: str = "user_note",
        ttl_days: int | None = None,
        expires_at: datetime | None = None,
        legacy_key: str | None = None,
        commit: bool = True,
    ) -> MemoryEntry:
        if not principal or not principal.user_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "UNAUTHORIZED", "message": "Missing authenticated principal."},
            )

        now = utc_now()
        resolved_sensitivity = sensitivity
        if resolved_sensitivity is None:
            resolved_sensitivity = (
                MemorySensitivity.SENSITIVE
                if category == MemoryCategory.PERSON_RELATIONSHIP
                else MemorySensitivity.NORMAL
            )

        resolved_expires_at = _as_utc(expires_at)
        if resolved_expires_at is None:
            if ttl_days is not None:
                resolved_expires_at = now + timedelta(days=ttl_days)
            elif category == MemoryCategory.TEMPORARY_FACT:
                resolved_expires_at = now + timedelta(days=DEFAULT_TEMPORARY_MEMORY_TTL_DAYS)

        clean_tags = list(dict.fromkeys(t.strip() for t in tags if t and t.strip()))
        entry = MemoryEntry(
            owner_user_id=principal.user_id,
            title=title.strip(),
            content=content.strip(),
            category=category.value,
            sensitivity=resolved_sensitivity.value,
            tags_json=clean_tags,
            source=source,
            legacy_key=legacy_key,
            created_at=now,
            updated_at=now,
            expires_at=resolved_expires_at,
        )
        self.db.add(entry)
        if commit:
            await self.db.commit()
            await self.db.refresh(entry)
        else:
            await self.db.flush()
        return entry

    async def soft_delete_entry(
        self,
        *,
        principal: AuthenticatedPrincipal,
        entry_id: str,
        commit: bool = True,
    ) -> bool:
        if not principal or not principal.user_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "UNAUTHORIZED", "message": "Missing authenticated principal."},
            )

        res = await self.db.execute(
            select(MemoryEntry).where(
                MemoryEntry.id == entry_id,
                MemoryEntry.owner_user_id == principal.user_id,
                MemoryEntry.deleted_at.is_(None),
            )
        )
        entry = res.scalar_one_or_none()
        if entry is None:
            return False

        entry.deleted_at = utc_now()
        if commit:
            await self.db.commit()
        else:
            await self.db.flush()
        return True

    async def import_legacy_notes_json(
        self,
        *,
        notes_path: Path,
        owner_user_id: str,
        commit: bool = True,
    ) -> int:
        """Idempotently imports legacy workspace/memory/notes.json without deleting the source file."""
        if not notes_path.exists():
            return 0

        raw_items = json.loads(notes_path.read_text(encoding="utf-8"))
        if not isinstance(raw_items, list):
            return 0

        existing_res = await self.db.execute(
            select(MemoryEntry.legacy_key).where(
                MemoryEntry.owner_user_id == owner_user_id,
                MemoryEntry.legacy_key.is_not(None),
            )
        )
        existing_keys = {row[0] for row in existing_res.all()}

        imported = 0
        for idx, item in enumerate(raw_items):
            if not isinstance(item, dict):
                continue
            title = str(item.get("title", "")).strip()
            content = str(item.get("content", "")).strip()
            if not title or not content:
                continue

            digest = hashlib.sha256(f"{item.get('id', idx)}|{title}|{content}".encode("utf-8")).hexdigest()[:32]
            legacy_key = f"notes_json:{digest}"
            if legacy_key in existing_keys:
                continue

            saved_at = utc_now()
            raw_saved = item.get("saved_at")
            if isinstance(raw_saved, str):
                try:
                    saved_at = _as_utc(datetime.fromisoformat(raw_saved)) or saved_at
                except ValueError:
                    pass

            tags = [str(t).strip() for t in item.get("tags", []) if str(t).strip()]
            self.db.add(
                MemoryEntry(
                    owner_user_id=owner_user_id,
                    title=title,
                    content=content,
                    category=MemoryCategory.EXPLICIT_NOTE.value,
                    sensitivity=MemorySensitivity.NORMAL.value,
                    tags_json=list(dict.fromkeys(tags)),
                    source="legacy_notes_json",
                    legacy_key=legacy_key,
                    created_at=saved_at,
                    updated_at=saved_at,
                    expires_at=None,
                )
            )
            existing_keys.add(legacy_key)
            imported += 1

        if imported > 0:
            if commit:
                await self.db.commit()
            else:
                await self.db.flush()
        return imported


    async def list_entries(
        self,
        *,
        principal: AuthenticatedPrincipal,
        limit: int = 20,
        offset: int = 0,
        category: MemoryCategory | None = None,
        sensitivity: MemorySensitivity | None = None,
        query: str | None = None,
    ) -> list[MemoryEntry]:
        if not principal or not principal.user_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "UNAUTHORIZED", "message": "Missing authenticated principal."},
            )

        now = utc_now()
        stmt = select(MemoryEntry).where(
            MemoryEntry.owner_user_id == principal.user_id,
            MemoryEntry.deleted_at.is_(None),
            or_(MemoryEntry.expires_at.is_(None), MemoryEntry.expires_at > now),
        )
        if category is not None:
            stmt = stmt.where(MemoryEntry.category == category.value)
        if sensitivity is not None:
            stmt = stmt.where(MemoryEntry.sensitivity == sensitivity.value)
        if query and query.strip():
            like = f"%{query.strip()}%"
            stmt = stmt.where(
                or_(MemoryEntry.title.ilike(like), MemoryEntry.content.ilike(like))
            )

        stmt = (
            stmt.order_by(MemoryEntry.updated_at.desc(), MemoryEntry.id.desc())
            .limit(min(max(limit, 1), 100))
            .offset(max(offset, 0))
        )
        return list((await self.db.execute(stmt)).scalars().all())

    async def get_entry(
        self,
        *,
        principal: AuthenticatedPrincipal,
        entry_id: str,
    ) -> MemoryEntry | None:
        if not principal or not principal.user_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "UNAUTHORIZED", "message": "Missing authenticated principal."},
            )

        now = utc_now()
        res = await self.db.execute(
            select(MemoryEntry).where(
                MemoryEntry.id == entry_id,
                MemoryEntry.owner_user_id == principal.user_id,
                MemoryEntry.deleted_at.is_(None),
                or_(MemoryEntry.expires_at.is_(None), MemoryEntry.expires_at > now),
            )
        )
        return res.scalar_one_or_none()

    async def update_entry(
        self,
        *,
        principal: AuthenticatedPrincipal,
        entry_id: str,
        title: str | None = None,
        content: str | None = None,
        category: MemoryCategory | None = None,
        sensitivity: MemorySensitivity | None = None,
        tags: Iterable[str] | None = None,
        commit: bool = True,
    ) -> MemoryEntry | None:
        entry = await self.get_entry(principal=principal, entry_id=entry_id)
        if entry is None:
            return None

        if title is not None:
            clean_title = title.strip()
            if not clean_title:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail={"code": "INVALID_TITLE", "message": "Memory title cannot be empty."},
                )
            entry.title = clean_title
        if content is not None:
            clean_content = content.strip()
            if not clean_content:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail={"code": "INVALID_CONTENT", "message": "Memory content cannot be empty."},
                )
            entry.content = clean_content
        if category is not None:
            entry.category = category.value
        if sensitivity is not None:
            entry.sensitivity = sensitivity.value
        if tags is not None:
            entry.tags_json = list(dict.fromkeys(t.strip() for t in tags if t and t.strip()))

        entry.updated_at = utc_now()
        if commit:
            await self.db.commit()
            await self.db.refresh(entry)
        else:
            await self.db.flush()
        return entry

class MemoryRetrievalService:
    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def retrieve(
        self,
        *,
        principal: AuthenticatedPrincipal,
        query: str,
        conversation_id: str | None = None,
        limit: int = 5,
        token_budget: int = 1200,
        include_sensitive: bool = False,
        categories: set[str] | None = None,
    ) -> list[MemoryCandidate]:
        del conversation_id  # Reserved for conversation-aware boosts in PR 6
        if not principal or not principal.user_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "UNAUTHORIZED", "message": "Missing authenticated principal."},
            )

        clean_query = (query or "").strip()
        if not clean_query or limit <= 0 or token_budget <= 0:
            return []

        capped_limit = min(limit, 20)
        now = utc_now()

        allowed_sensitivities = [MemorySensitivity.NORMAL.value]
        if include_sensitive:
            allowed_sensitivities.append(MemorySensitivity.SENSITIVE.value)

        stmt = select(MemoryEntry).where(
            MemoryEntry.owner_user_id == principal.user_id,
            MemoryEntry.deleted_at.is_(None),
            MemoryEntry.sensitivity.in_(allowed_sensitivities),
            or_(MemoryEntry.expires_at.is_(None), MemoryEntry.expires_at > now),
        )
        if categories:
            stmt = stmt.where(MemoryEntry.category.in_(categories))

        rows = (await self.db.execute(stmt)).scalars().all()
        if not rows:
            return []

        q_lower = clean_query.lower()
        q_tokens = _extract_tokens(clean_query)
        scored: list[tuple[float, float, str, MemoryEntry, int]] = []

        for row in rows:
            exp = _as_utc(row.expires_at)
            if exp is not None and exp <= now:
                continue

            title_l = row.title.lower()
            content_l = row.content.lower()
            tags = tuple(str(t) for t in (row.tags_json or []))
            tags_l = [t.lower() for t in tags]

            lexical = 0.0
            if q_lower in title_l:
                lexical += 5.0
            if q_lower in content_l:
                lexical += 3.0

            for tok in q_tokens:
                if tok in title_l:
                    lexical += 2.0
                if any(tok in t for t in tags_l):
                    lexical += 1.8
                if tok in content_l:
                    lexical += 1.0

            if lexical <= 0.0:
                continue

            updated_utc = _as_utc(row.updated_at) or now
            age_days = max(0.0, (now - updated_utc).total_seconds() / 86400.0)
            recency_bonus = max(0.0, 1.0 - (age_days / 90.0)) * 0.5
            category_bonus = _CATEGORY_BOOST.get(row.category, 0.0)
            total_score = round(lexical + recency_bonus + category_bonus, 4)

            est_tokens = estimate_tokens(f"{row.title}\n{row.content}\n{' '.join(tags)}")
            scored.append((total_score, updated_utc.timestamp(), row.id, row, est_tokens))

        scored.sort(key=lambda item: (-item[0], -item[1], item[2]))

        results: list[MemoryCandidate] = []
        used_tokens = 0
        for score, _ts, _rid, row, est_tokens in scored:
            if len(results) >= capped_limit:
                break
            if used_tokens + est_tokens > token_budget:
                continue
            used_tokens += est_tokens
            results.append(
                MemoryCandidate(
                    id=row.id,
                    title=row.title,
                    content=row.content,
                    category=row.category,
                    sensitivity=row.sensitivity,
                    tags=tuple(str(t) for t in (row.tags_json or [])),
                    source=row.source,
                    trust_level="untrusted_memory",
                    score=score,
                    estimated_tokens=est_tokens,
                    created_at=_as_utc(row.created_at) or now,
                    updated_at=_as_utc(row.updated_at) or now,
                    expires_at=_as_utc(row.expires_at),
                )
            )
        return results
