from typing import Any
from pydantic import BaseModel, ConfigDict, Field

from app.context.memory_retrieval import MemoryService
from app.core.security import AuthenticatedPrincipal
from app.db.models.memory import MemoryCategory, MemorySensitivity
from app.db.session import AsyncSessionLocal
from app.schemas.task import RiskLevel
from app.tools.base import SideEffectClass, ToolContext, ToolResult


class SaveNoteArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=1, max_length=160)
    content: str = Field(min_length=1, max_length=10_000)
    tags: list[str] = Field(default_factory=list)
    category: MemoryCategory = MemoryCategory.EXPLICIT_NOTE
    sensitivity: MemorySensitivity | None = None
    ttl_days: int | None = Field(default=None, ge=1, le=3650)


class SavedMemoryMeta(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    title: str
    category: str
    sensitivity: str
    tags: list[str]
    saved_at: str
    expires_at: str | None = None


class SaveNoteOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    saved: SavedMemoryMeta
    content: str


class SaveNoteTool:
    tool_id = "memory.save_note"
    version = "2.0.0"
    description = "Save a user-scoped persistent note or fact into NEXUS long-term memory."
    risk_level = RiskLevel.MEDIUM
    input_model = SaveNoteArgs
    output_model = SaveNoteOutput
    required_permissions = ("memory.write",)
    timeout_seconds = 10.0
    side_effect_class = SideEffectClass.LOCAL_MUTATION
    idempotent = False
    max_output_bytes = 32_768

    def validate_arguments(self, arguments: dict[str, Any]) -> None:
        SaveNoteArgs.model_validate(arguments)

    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolResult:
        if not context.user_id:
            return ToolResult(success=False, data={}, error_code="UNAUTHORIZED_MEMORY_ACCESS")

        args = SaveNoteArgs.model_validate(arguments)
        principal = AuthenticatedPrincipal(user_id=context.user_id)

        try:
            if context.db is not None:
                entry = await MemoryService(context.db).create_entry(
                    principal=principal,
                    title=args.title,
                    content=args.content,
                    tags=args.tags,
                    category=args.category,
                    sensitivity=args.sensitivity,
                    ttl_days=args.ttl_days,
                    commit=False,
                )
            else:
                async with AsyncSessionLocal() as session:
                    entry = await MemoryService(session).create_entry(
                        principal=principal,
                        title=args.title,
                        content=args.content,
                        tags=args.tags,
                        category=args.category,
                        sensitivity=args.sensitivity,
                        ttl_days=args.ttl_days,
                        commit=True,
                    )

            saved = {
                "id": entry.id,
                "title": entry.title,
                "category": entry.category,
                "sensitivity": entry.sensitivity,
                "tags": entry.tags_json,
                "saved_at": entry.created_at.isoformat(),
                "expires_at": entry.expires_at.isoformat() if entry.expires_at else None,
            }
            return ToolResult(
                success=True,
                data={"saved": saved, "content": f"Saved memory: {entry.title}"},
            )
        except Exception:
            return ToolResult(success=False, data={}, error_code="MEMORY_SAVE_FAILED")

    async def verify(self, arguments: dict[str, Any], result: ToolResult, context: ToolContext) -> bool:
        return result.success and isinstance(result.data.get("saved"), dict) and bool(result.data["saved"].get("id"))
