import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.context.memory_retrieval import estimate_tokens
from app.core.security import AuthenticatedPrincipal
from app.db.models.identity import User

_BLOCKED_KEY_SUBSTRINGS = (
    "secret",
    "token",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "credential",
    "auth",
    "private",
    "ssn",
    "bank",
    "card",
    "health",
    "medical",
    "salary",
    "pin",
)

_ALWAYS_ALLOWED_PREF_KEYS = {
    "preferred_language",
    "language",
    "timezone",
    "response_style",
    "units",
}

_REQUEST_RELEVANT_PREF_MAP: dict[str, tuple[str, ...]] = {
    "workspace_preferences": ("file", "folder", "sandbox", "save", "read", "write", "dir"),
    "coding_stack": ("code", "python", "fastapi", "flutter", "git", "build", "test", "script"),
    "communication_style": ("sms", "text", "message", "call", "email", "draft", "reply"),
    "search_region": ("search", "web", "news", "weather", "local"),
}

_ALLOWED_SESSION_KEYS = ("input_mode", "language", "execution_mode")


def _is_blocked_key(key: str) -> bool:
    low = key.lower()
    return any(bad in low for bad in _BLOCKED_KEY_SUBSTRINGS)


def _as_iso(dt: datetime | None) -> str:
    if dt is None:
        return datetime.now(timezone.utc).isoformat()
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.astimezone(timezone.utc).isoformat()


@dataclass(frozen=True)
class UserContextSnapshot:
    stable_profile: dict[str, Any] = field(default_factory=dict)
    session_context: dict[str, Any] = field(default_factory=dict)
    source: str = "user_profile"
    trust_level: str = "user_preferences"
    updated_at: str = ""
    estimated_tokens: int = 0


class UserContextManager:
    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def load(
        self,
        *,
        principal: AuthenticatedPrincipal,
        instruction: str,
        session_data: dict[str, Any] | None = None,
        token_budget: int = 300,
    ) -> UserContextSnapshot:
        if not principal or not principal.user_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "UNAUTHORIZED", "message": "Missing authenticated principal."},
            )

        user = await self.db.get(User, principal.user_id)
        instr_low = (instruction or "").lower()

        stable_profile: dict[str, Any] = {}
        updated_iso = _as_iso(user.updated_at if user else None)

        if user is not None and user.is_active:
            if user.display_name and user.display_name.strip():
                stable_profile["display_name"] = user.display_name.strip()

            prefs = user.preferences_json if isinstance(user.preferences_json, dict) else {}
            filtered_prefs: dict[str, Any] = {}
            for key, val in sorted(prefs.items()):
                if not isinstance(key, str) or _is_blocked_key(key) or val is None:
                    continue
                if key in _ALWAYS_ALLOWED_PREF_KEYS:
                    filtered_prefs[key] = val
                    continue
                triggers = _REQUEST_RELEVANT_PREF_MAP.get(key)
                if triggers and any(t in instr_low for t in triggers):
                    filtered_prefs[key] = val

            if filtered_prefs:
                stable_profile["preferences"] = filtered_prefs

        session_context: dict[str, Any] = {}
        if isinstance(session_data, dict):
            for key in _ALLOWED_SESSION_KEYS:
                val = session_data.get(key)
                if val is not None and str(val).strip():
                    session_context[key] = str(val).strip()

        # Enforce token budget by trimming optional preferences first if oversized
        def _measure(profile: dict[str, Any], sess: dict[str, Any]) -> int:
            return estimate_tokens(
                json.dumps({"stable_profile": profile, "session_context": sess}, sort_keys=True)
            )

        tokens = _measure(stable_profile, session_context)
        if tokens > token_budget and "preferences" in stable_profile:
            trimmed_prefs: dict[str, Any] = {}
            for k, v in stable_profile["preferences"].items():
                candidate_profile = {**stable_profile, "preferences": {**trimmed_prefs, k: v}}
                if _measure(candidate_profile, session_context) <= token_budget:
                    trimmed_prefs[k] = v
            if trimmed_prefs:
                stable_profile["preferences"] = trimmed_prefs
            else:
                stable_profile.pop("preferences", None)
            tokens = _measure(stable_profile, session_context)

        if tokens > token_budget:
            stable_profile = {}
            tokens = _measure(stable_profile, session_context)

        return UserContextSnapshot(
            stable_profile=stable_profile,
            session_context=session_context,
            source="user_profile",
            trust_level="user_preferences",
            updated_at=updated_iso,
            estimated_tokens=tokens,
        )
