import re
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import AuthenticatedPrincipal
from app.db.models.contact import ContactAlias, normalize_alias, utc_now

_EXPLICIT_PHONE_RE = re.compile(r"\+?\d[\d\s-]{6,16}\d")

_CONTACT_INTENT_PATTERNS = (
    re.compile(
        r"\b(?:send\s+(?:an?\s+)?(?:sms|text|message)\s+to)\s+(?:my\s+)?([A-Za-z][A-Za-z0-9_'\- ]{0,48}?)(?:\s+(?:saying|that|about|with|please|now|:)\b|[.,!?\n]|$)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:call|dial|ring|phone)\s+(?:my\s+)?([A-Za-z][A-Za-z0-9_'\- ]{0,48}?)(?:\s+(?:now|please|immediately|about|on|at|saying|to|and|:)\b|[.,!?\n]|$)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:text|sms|message)\s+(?:to\s+)?(?:my\s+)?([A-Za-z][A-Za-z0-9_'\- ]{0,48}?)(?:\s+(?:saying|that|about|with|please|now|:)\b|[.,!?\n]|$)",
        re.IGNORECASE,
    ),
)

_IGNORED_FIRST_TOKENS = {
    "him",
    "her",
    "them",
    "me",
    "someone",
    "anybody",
    "anyone",
    "back",
    "saying",
    "that",
    "a",
    "an",
    "the",
    "number",
    "phone",
    "sms",
    "text",
    "message",
}


def extract_contact_target_span(instruction: str) -> str | None:
    text = (instruction or "").strip()
    if not text or _EXPLICIT_PHONE_RE.search(text):
        return None

    for pattern in _CONTACT_INTENT_PATTERNS:
        match = pattern.search(text)
        if match:
            span = " ".join(match.group(1).strip().split())
            if not span:
                continue
            first_word = span.split()[0].lower().strip("'\"")
            if first_word in _IGNORED_FIRST_TOKENS:
                return None
            return span
    return None


@dataclass(frozen=True)
class ContactResolution:
    status: Literal["resolved", "ambiguous", "not_found", "unauthorized"]
    contact_id: str | None = None
    display_name: str | None = None
    phone_number: str | None = None
    confidence: float | None = None
    source: str | None = None
    query: str = ""
    candidate_names: tuple[str, ...] = ()

    def to_resolved_entity(self) -> dict[str, Any]:
        return {
            "entity_type": "contact_alias",
            "status": self.status,
            "contact_id": self.contact_id,
            "display_name": self.display_name,
            "phone_number": self.phone_number,
            "confidence": self.confidence,
            "source": self.source or "contact_aliases",
            "trust_level": "authorized_contact_alias",
            "timestamp": utc_now().isoformat(),
        }


class ContactAliasResolver:
    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def create_alias(
        self,
        *,
        principal: AuthenticatedPrincipal,
        alias: str,
        display_name: str,
        phone_number: str,
        relationship_label: str | None = None,
        notes: str | None = None,
        commit: bool = True,
    ) -> ContactAlias:
        if not principal or not principal.user_id:
            raise PermissionError("Missing authenticated principal.")

        clean_alias = " ".join(alias.strip().split())
        clean_phone = phone_number.strip().replace(" ", "")
        row = ContactAlias(
            owner_user_id=principal.user_id,
            alias=clean_alias,
            alias_normalized=normalize_alias(clean_alias),
            display_name=" ".join(display_name.strip().split()),
            phone_number=clean_phone,
            relationship_label=relationship_label.strip() if relationship_label else None,
            notes=notes.strip() if notes else None,
        )
        self.db.add(row)
        if commit:
            await self.db.commit()
            await self.db.refresh(row)
        else:
            await self.db.flush()
        return row

    async def list_aliases(
        self,
        *,
        principal: AuthenticatedPrincipal,
        query: str | None = None,
    ) -> list[ContactAlias]:
        if not principal or not principal.user_id:
            return []
        stmt = select(ContactAlias).where(
            ContactAlias.owner_user_id == principal.user_id,
            ContactAlias.deleted_at.is_(None),
        )
        if query and query.strip():
            q_low = query.strip().lower()
            rows = list(
                (await self.db.execute(stmt.order_by(ContactAlias.display_name.asc()))).scalars().all()
            )
            return [
                r
                for r in rows
                if q_low in r.alias_normalized
                or q_low in r.display_name.lower()
                or q_low in r.phone_number.lower()
                or (r.relationship_label and q_low in r.relationship_label.lower())
            ]
        res = await self.db.execute(stmt.order_by(ContactAlias.display_name.asc()))
        return list(res.scalars().all())

    async def get_alias(
        self,
        *,
        principal: AuthenticatedPrincipal,
        contact_id: str,
    ) -> ContactAlias | None:
        if not principal or not principal.user_id:
            return None
        res = await self.db.execute(
            select(ContactAlias).where(
                ContactAlias.id == contact_id,
                ContactAlias.owner_user_id == principal.user_id,
                ContactAlias.deleted_at.is_(None),
            )
        )
        return res.scalar_one_or_none()

    async def update_alias(
        self,
        *,
        principal: AuthenticatedPrincipal,
        contact_id: str,
        alias: str | None = None,
        display_name: str | None = None,
        phone_number: str | None = None,
        relationship_label: str | None = None,
        notes: str | None = None,
        commit: bool = True,
    ) -> ContactAlias | None:
        row = await self.get_alias(principal=principal, contact_id=contact_id)
        if row is None:
            return None
        if alias is not None:
            clean_alias = " ".join(alias.strip().split())
            row.alias = clean_alias
            row.alias_normalized = normalize_alias(clean_alias)
        if display_name is not None:
            row.display_name = " ".join(display_name.strip().split())
        if phone_number is not None:
            row.phone_number = phone_number.strip().replace(" ", "")
        if relationship_label is not None:
            row.relationship_label = relationship_label.strip() or None
        if notes is not None:
            row.notes = notes.strip() or None
        row.updated_at = utc_now()
        if commit:
            await self.db.commit()
            await self.db.refresh(row)
        else:
            await self.db.flush()
        return row

    async def delete_alias(
        self,
        *,
        principal: AuthenticatedPrincipal,
        contact_id: str,
        commit: bool = True,
    ) -> bool:
        if not principal or not principal.user_id:
            return False
        res = await self.db.execute(
            select(ContactAlias).where(
                ContactAlias.id == contact_id,
                ContactAlias.owner_user_id == principal.user_id,
                ContactAlias.deleted_at.is_(None),
            )
        )
        row = res.scalar_one_or_none()
        if row is None:
            return False
        row.deleted_at = utc_now()
        if commit:
            await self.db.commit()
        else:
            await self.db.flush()
        return True

    async def resolve(
        self,
        *,
        principal: AuthenticatedPrincipal | None,
        query: str,
    ) -> ContactResolution:
        clean_query = normalize_alias(query)
        if principal is None or not principal.user_id:
            return ContactResolution(
                status="unauthorized",
                confidence=0.0,
                source="contact_aliases",
                query=clean_query,
            )

        if not clean_query:
            return ContactResolution(
                status="not_found",
                confidence=0.0,
                source="contact_aliases",
                query=clean_query,
            )

        rows = await self.list_aliases(principal=principal)
        if not rows:
            return ContactResolution(
                status="not_found",
                confidence=0.0,
                source="contact_aliases",
                query=clean_query,
            )

        # Tier 1: exact match on alias_normalized or full display_name
        exact = [
            r
            for r in rows
            if r.alias_normalized == clean_query or normalize_alias(r.display_name) == clean_query
        ]
        if len(exact) == 1:
            hit = exact[0]
            return ContactResolution(
                status="resolved",
                contact_id=hit.id,
                display_name=hit.display_name,
                phone_number=hit.phone_number,
                confidence=1.0,
                source="contact_aliases",
                query=clean_query,
            )
        if len(exact) > 1:
            names = tuple(dict.fromkeys(r.display_name for r in exact[:5]))
            return ContactResolution(
                status="ambiguous",
                confidence=0.5,
                source="contact_aliases",
                query=clean_query,
                candidate_names=names,
            )

        # Tier 2: word/prefix match on alias or display_name tokens (e.g., "Rafi" -> "Rafi Ahmed", "Rafi Khan")
        partial = []
        for r in rows:
            name_tokens = normalize_alias(r.display_name).split()
            alias_tokens = r.alias_normalized.split()
            if (
                clean_query in name_tokens
                or clean_query in alias_tokens
                or normalize_alias(r.display_name).startswith(clean_query + " ")
                or r.alias_normalized.startswith(clean_query + " ")
            ):
                partial.append(r)

        if len(partial) == 1:
            hit = partial[0]
            return ContactResolution(
                status="resolved",
                contact_id=hit.id,
                display_name=hit.display_name,
                phone_number=hit.phone_number,
                confidence=0.85,
                source="contact_aliases",
                query=clean_query,
            )
        if len(partial) > 1:
            names = tuple(dict.fromkeys(r.display_name for r in partial[:5]))
            return ContactResolution(
                status="ambiguous",
                confidence=0.4,
                source="contact_aliases",
                query=clean_query,
                candidate_names=names,
            )

        return ContactResolution(
            status="not_found",
            confidence=0.0,
            source="contact_aliases",
            query=clean_query,
        )

    async def resolve_from_instruction(
        self,
        *,
        principal: AuthenticatedPrincipal | None,
        instruction: str,
    ) -> ContactResolution | None:
        span = extract_contact_target_span(instruction)
        if not span:
            return None

        words = span.split()
        candidate_queries: list[str] = []
        for count in (min(3, len(words)), min(2, len(words)), 1):
            q = " ".join(words[:count])
            if q and q not in candidate_queries:
                candidate_queries.append(q)

        for q in candidate_queries:
            res = await self.resolve(principal=principal, query=q)
            if res.status in ("unauthorized", "resolved", "ambiguous"):
                return res

        return ContactResolution(
            status="not_found",
            confidence=0.0,
            source="contact_aliases",
            query=words[0],
        )
