import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from pydantic import BaseModel, Field

from app.schemas.task import RiskLevel
from app.tools.base import ToolContext, ToolResult


class SaveNoteArgs(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    content: str = Field(min_length=1, max_length=10_000)
    tags: list[str] = Field(default_factory=list)


class SaveNoteTool:
    tool_id = "memory.save_note"
    version = "1.0.0"
    description = "Save a persistent personal note or fact into NEXUS long-term memory."
    risk_level = RiskLevel.MEDIUM

    def _memory_file(self, workspace_root: str) -> Path:
        mem_dir = Path(workspace_root).resolve().parent / "memory"
        mem_dir.mkdir(parents=True, exist_ok=True)
        return mem_dir / "notes.json"

    def validate_arguments(self, arguments: dict[str, Any]) -> None:
        SaveNoteArgs.model_validate(arguments)

    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolResult:
        args = SaveNoteArgs.model_validate(arguments)
        try:
            mem_file = self._memory_file(context.workspace_root)
            notes = json.loads(mem_file.read_text(encoding="utf-8")) if mem_file.exists() else []
            entry = {
                "id": len(notes) + 1,
                "title": args.title,
                "content": args.content,
                "tags": args.tags,
                "saved_at": datetime.now(timezone.utc).isoformat(),
            }
            notes.append(entry)
            mem_file.write_text(json.dumps(notes, indent=2, ensure_ascii=False), encoding="utf-8")
            return ToolResult(success=True, data={"saved": entry, "content": f"Saved memory: {args.title}"})
        except Exception:
            return ToolResult(success=False, data={}, error_code="MEMORY_SAVE_FAILED")

    async def verify(self, arguments: dict[str, Any], result: ToolResult, context: ToolContext) -> bool:
        return result.success and "saved" in result.data
