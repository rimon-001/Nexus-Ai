from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field
from app.schemas.task import RiskLevel
from app.tools.base import SideEffectClass, ToolContext, ToolResult, resolve_sandbox_path


class ListDirArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(default=".", max_length=255)


class DirEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    type: Literal["dir", "file"]
    size_bytes: int | None = None


class ListDirOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str
    entries: list[DirEntry]


class ListDirTool:
    tool_id = "filesystem.list_dir"
    version = "1.0.0"
    description = "List files and folders inside a directory in the approved workspace sandbox."
    risk_level = RiskLevel.LOW
    input_model = ListDirArgs
    output_model = ListDirOutput
    required_permissions = ("filesystem.read",)
    timeout_seconds = 10.0
    side_effect_class = SideEffectClass.READ_ONLY
    idempotent = True
    max_output_bytes = 65_536

    def validate_arguments(self, arguments: dict[str, Any]) -> None:
        ListDirArgs.model_validate(arguments)

    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolResult:
        args = ListDirArgs.model_validate(arguments)
        try:
            target = resolve_sandbox_path(context.workspace_root, args.path)
            if not target.exists() or not target.is_dir():
                return ToolResult(success=False, data={}, error_code="DIR_NOT_FOUND")
            entries = sorted(
                [
                    {
                        "name": p.name,
                        "type": "dir" if p.is_dir() else "file",
                        "size_bytes": p.stat().st_size if p.is_file() else None,
                    }
                    for p in target.iterdir()
                ],
                key=lambda x: x["name"],
            )
            return ToolResult(success=True, data={"path": args.path, "entries": entries})
        except ValueError:
            return ToolResult(success=False, data={}, error_code="PATH_OUTSIDE_SANDBOX")
        except Exception:
            return ToolResult(success=False, data={}, error_code="LIST_DIR_FAILED")

    async def verify(self, arguments: dict[str, Any], result: ToolResult, context: ToolContext) -> bool:
        return result.success and "entries" in result.data
