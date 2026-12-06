from typing import Any
from pydantic import BaseModel, Field
from app.schemas.task import RiskLevel
from app.tools.base import ToolContext, ToolResult, resolve_sandbox_path


class CreateTextArgs(BaseModel):
    path: str = Field(min_length=1, max_length=255)
    content: str = Field(max_length=100_000)


class CreateTextTool:
    tool_id = "filesystem.create_text"
    version = "1.0.0"
    description = "Create a new UTF-8 text file inside the approved workspace sandbox without overwriting."
    risk_level = RiskLevel.MEDIUM

    def validate_arguments(self, arguments: dict[str, Any]) -> None:
        CreateTextArgs.model_validate(arguments)

    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolResult:
        args = CreateTextArgs.model_validate(arguments)
        try:
            target = resolve_sandbox_path(context.workspace_root, args.path)
            if target.exists():
                return ToolResult(success=False, data={}, error_code="FILE_ALREADY_EXISTS")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(args.content, encoding="utf-8")
            return ToolResult(
                success=True,
                data={"path": args.path, "size_bytes": len(args.content.encode("utf-8"))},
            )
        except ValueError:
            return ToolResult(success=False, data={}, error_code="PATH_OUTSIDE_SANDBOX")
        except Exception:
            return ToolResult(success=False, data={}, error_code="WRITE_FAILED")

    async def verify(self, arguments: dict[str, Any], result: ToolResult, context: ToolContext) -> bool:
        if not result.success:
            return False
        args = CreateTextArgs.model_validate(arguments)
        try:
            target = resolve_sandbox_path(context.workspace_root, args.path)
            return target.exists() and target.is_file() and target.read_text(encoding="utf-8") == args.content
        except Exception:
            return False
