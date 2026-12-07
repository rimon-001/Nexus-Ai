from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from app.schemas.task import RiskLevel


@dataclass(frozen=True)
class ToolContext:
    task_id: str
    step_id: str
    workspace_root: str
    user_id: str | None = None
    db: Any = None


@dataclass
class ToolResult:
    success: bool
    data: dict[str, Any]
    error_code: str | None = None


class Tool(Protocol):
    tool_id: str
    version: str
    description: str
    risk_level: RiskLevel

    def validate_arguments(self, arguments: dict[str, Any]) -> None: ...
    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolResult: ...
    async def verify(self, arguments: dict[str, Any], result: ToolResult, context: ToolContext) -> bool: ...


def resolve_sandbox_path(workspace_root: str, relative_path: str) -> Path:
    if not relative_path or relative_path.startswith("/") or relative_path.startswith("\\"):
        raise ValueError("Absolute paths are not allowed.")

    root = Path(workspace_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    target = (root / relative_path).resolve()

    if target != root and root not in target.parents:
        raise ValueError("Path escapes the approved workspace sandbox.")

    return target
