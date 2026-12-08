from typing import Any
from pydantic import BaseModel, ConfigDict, Field

from app.context.memory_retrieval import MemoryRetrievalService
from app.core.security import AuthenticatedPrincipal
from app.db.session import AsyncSessionLocal
from app.schemas.task import RiskLevel
from app.tools.base import SideEffectClass, ToolContext, ToolResult


class SearchNotesArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(default="", max_length=200)
    limit: int = Field(default=5, ge=1, le=10)


class MemoryMatchItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    title: str
    content: str
    category: str
    tags: list[str]
    source: str
    score: float


class SearchNotesOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    matches: list[MemoryMatchItem]
    content: str


class SearchNotesTool:
    tool_id = "memory.search_notes"
    version = "2.0.0"
    description = "Search the authenticated user's saved notes and memories by keyword (bounded)."
    risk_level = RiskLevel.LOW
    input_model = SearchNotesArgs
    output_model = SearchNotesOutput
    required_permissions = ("memory.read",)
    timeout_seconds = 10.0
    side_effect_class = SideEffectClass.READ_ONLY
    idempotent = True
    max_output_bytes = 65_536

    def validate_arguments(self, arguments: dict[str, Any]) -> None:
        SearchNotesArgs.model_validate(arguments)

    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolResult:
        if not context.user_id:
            return ToolResult(success=False, data={}, error_code="UNAUTHORIZED_MEMORY_ACCESS")

        args = SearchNotesArgs.model_validate(arguments)
        q = args.query.strip()
        if not q:
            return ToolResult(
                success=True,
                data={
                    "matches": [],
                    "content": "Please provide a specific keyword to search your memories.",
                },
            )

        principal = AuthenticatedPrincipal(user_id=context.user_id)
        try:
            if context.db is not None:
                candidates = await MemoryRetrievalService(context.db).retrieve(
                    principal=principal,
                    query=q,
                    limit=args.limit,
                    token_budget=1200,
                )
            else:
                async with AsyncSessionLocal() as session:
                    candidates = await MemoryRetrievalService(session).retrieve(
                        principal=principal,
                        query=q,
                        limit=args.limit,
                        token_budget=1200,
                    )

            matches = [
                {
                    "id": c.id,
                    "title": c.title,
                    "content": c.content,
                    "category": c.category,
                    "tags": list(c.tags),
                    "source": c.source,
                    "score": c.score,
                }
                for c in candidates
            ]
            summary = (
                "; ".join(f"{m['title']}: {m['content']}" for m in matches)
                if matches
                else f"No memories found for {q}."
            )
            return ToolResult(success=True, data={"matches": matches, "content": summary})
        except Exception:
            return ToolResult(success=False, data={}, error_code="MEMORY_SEARCH_FAILED")

    async def verify(self, arguments: dict[str, Any], result: ToolResult, context: ToolContext) -> bool:
        return result.success and "matches" in result.data
