from typing import Any
from pydantic import BaseModel, ConfigDict, Field
from app.schemas.task import RiskLevel
from app.tools.base import SideEffectClass, ToolContext, ToolResult, resolve_sandbox_path


class AppendTextArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(min_length=1, max_length=255)
    content: str = Field(min_length=1, max_length=100_000)


class AppendTextOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str
    appended_bytes: int


class AppendTextTool:
    tool_id = "filesystem.append_text"
    version = "1.0.0"
    description = "Append UTF-8 text to an existing file inside the approved workspace sandbox."
    risk_level = RiskLevel.MEDIUM
    input_model = AppendTextArgs
    output_model = AppendTextOutput
    required_permissions = ("filesystem.write",)
    timeout_seconds = 10.0
    side_effect_class = SideEffectClass.LOCAL_MUTATION
    idempotent = False
    max_output_bytes = 16_384

    def validate_arguments(self, arguments: dict[str, Any]) -> None:
        AppendTextArgs.model_validate(arguments)

    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolResult:
        args = AppendTextArgs.model_validate(arguments)
        try:
            target = resolve_sandbox_path(context.workspace_root, args.path)
            if not target.exists() or not target.is_file():
                return ToolResult(success=False, data={}, error_code="FILE_NOT_FOUND")
            existing = target.read_text(encoding="utf-8")
            updated = existing + args.content
            target.write_text(updated, encoding="utf-8")
            return ToolResult(
                success=True,
                data={"path": args.path, "appended_bytes": len(args.content.encode("utf-8"))},
            )
        except ValueError:
            return ToolResult(success=False, data={}, error_code="PATH_OUTSIDE_SANDBOX")
        except Exception:
            return ToolResult(success=False, data={}, error_code="APPEND_FAILED")

    async def verify(self, arguments: dict[str, Any], result: ToolResult, context: ToolContext) -> bool:
        if not result.success:
            return False
        args = AppendTextArgs.model_validate(arguments)
        try:
            target = resolve_sandbox_path(context.workspace_root, args.path)
            return target.exists() and target.read_text(encoding="utf-8").endswith(args.content)
        except Exception:
            return False
