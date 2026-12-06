import json
from pathlib import Path
from typing import Any
from pydantic import BaseModel, Field

from app.schemas.task import RiskLevel
from app.tools.base import ToolContext, ToolResult


class SearchNotesArgs(BaseModel):
    query: str = Field(default="", max_length=200)


class SearchNotesTool:
    tool_id = "memory.search_notes"
    version = "1.0.0"
    description = "Search saved notes and facts in NEXUS long-term memory by keyword."
    risk_level = RiskLevel.LOW

    def _memory_file(self, workspace_root: str) -> Path:
        return Path(workspace_root).resolve().parent / "memory" / "notes.json"

    def validate_arguments(self, arguments: dict[str, Any]) -> None:
        SearchNotesArgs.model_validate(arguments)

    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolResult:
        args = SearchNotesArgs.model_validate(arguments)
        try:
            mem_file = self._memory_file(context.workspace_root)
            if not mem_file.exists():
                return ToolResult(success=True, data={"matches": [], "content": "No memories saved yet."})

            notes = json.loads(mem_file.read_text(encoding="utf-8"))
            q = args.query.strip().lower()
            matches = [
                n for n in notes
                if not q
                or q in n["title"].lower()
                or q in n["content"].lower()
                or any(q in t.lower() for t in n.get("tags", []))
            ]

            summary = (
                "; ".join(f"{m['title']}: {m['content']}" for m in matches)
                if matches
                else f"No memories found for {args.query}."
            )
            return ToolResult(success=True, data={"matches": matches, "content": summary})
        except Exception:
            return ToolResult(success=False, data={}, error_code="MEMORY_SEARCH_FAILED")

    async def verify(self, arguments: dict[str, Any], result: ToolResult, context: ToolContext) -> bool:
        return result.success and "matches" in result.data
