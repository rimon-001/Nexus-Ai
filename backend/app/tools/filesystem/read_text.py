from typing import Any
from pydantic import BaseModel, Field
from app.schemas.task import RiskLevel
from app.tools.base import ToolContext, ToolResult, resolve_sandbox_path


class ReadTextArgs(BaseModel):
    path: str = Field(min_length=1, max_length=255)


class ReadTextTool:
    tool_id = "filesystem.read_text"
    version = "1.0.0"
    description = "Read a UTF-8 text file inside the approved workspace sandbox."
    risk_level = RiskLevel.LOW

    def validate_arguments(self, arguments: dict[str, Any]) -> None:
        ReadTextArgs.model_validate(arguments)

    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolResult:
        args = ReadTextArgs.model_validate(arguments)
        try:
            target = resolve_sandbox_path(context.workspace_root, args.path)
            if not target.exists() or not target.is_file():
                return ToolResult(success=False, data={}, error_code="FILE_NOT_FOUND")
            content = target.read_text(encoding="utf-8")
            return ToolResult(
                success=True,
                data={"path": args.path, "content": content, "size_bytes": len(content.encode("utf-8"))},
            )
        except ValueError:
            return ToolResult(success=False, data={}, error_code="PATH_OUTSIDE_SANDBOX")
        except Exception:
            return ToolResult(success=False, data={}, error_code="READ_FAILED")

    async def verify(self, arguments: dict[str, Any], result: ToolResult, context: ToolContext) -> bool:
        return result.success and "content" in result.data
