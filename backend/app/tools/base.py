from dataclasses import dataclass
from enum import Enum
import json
from pathlib import Path
import re
from typing import Any, Protocol
from pydantic import BaseModel, ValidationError

from app.schemas.task import RiskLevel

_TEMPLATE_PATTERN = re.compile(r"\{\{\s*[a-zA-Z0-9_]+\.[a-zA-Z0-9_]+\s*\}\}")


class SideEffectClass(str, Enum):
    READ_ONLY = "read_only"
    LOCAL_MUTATION = "local_mutation"
    CLIENT_HANDOFF = "client_handoff"


class UnknownToolError(LookupError):
    def __init__(self, tool_id: str) -> None:
        self.tool_id = tool_id
        super().__init__(f"Unknown or unregistered tool: {tool_id}")


class ToolInputValidationError(ValueError):
    def __init__(self, tool_id: str, message: str) -> None:
        self.tool_id = tool_id
        super().__init__(f"Invalid arguments for {tool_id}: {message}")


class ToolOutputValidationError(ValueError):
    def __init__(self, tool_id: str, message: str) -> None:
        self.tool_id = tool_id
        super().__init__(f"Invalid output from {tool_id}: {message}")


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
    input_model: type[BaseModel]
    output_model: type[BaseModel]
    required_permissions: tuple[str, ...]
    timeout_seconds: float
    side_effect_class: SideEffectClass
    idempotent: bool
    max_output_bytes: int

    def validate_arguments(self, arguments: dict[str, Any]) -> None: ...
    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolResult: ...
    async def verify(self, arguments: dict[str, Any], result: ToolResult, context: ToolContext) -> bool: ...


def contains_template_ref(value: Any) -> bool:
    if isinstance(value, str):
        return bool(_TEMPLATE_PATTERN.search(value))
    if isinstance(value, dict):
        return any(contains_template_ref(v) for v in value.values())
    if isinstance(value, list):
        return any(contains_template_ref(v) for v in value)
    return False


def validate_tool_input(
    tool: Tool,
    arguments: dict[str, Any],
    *,
    allow_templates: bool = False,
) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        raise ToolInputValidationError(tool.tool_id, "Arguments must be a JSON object.")

    input_model = getattr(tool, "input_model", None)
    if allow_templates and contains_template_ref(arguments):
        if input_model is not None:
            allowed_keys = set(input_model.model_fields.keys())
            extra_keys = sorted(set(arguments.keys()) - allowed_keys)
            if extra_keys:
                raise ToolInputValidationError(
                    tool.tool_id,
                    f"Unexpected argument(s): {', '.join(extra_keys)}",
                )
            missing_keys = sorted(
                k
                for k, field in input_model.model_fields.items()
                if field.is_required() and k not in arguments
            )
            if missing_keys:
                raise ToolInputValidationError(
                    tool.tool_id,
                    f"Missing required argument(s): {', '.join(missing_keys)}",
                )
        return dict(arguments)

    try:
        if input_model is not None:
            validated = input_model.model_validate(arguments)
            tool.validate_arguments(arguments)
            return validated.model_dump()
        tool.validate_arguments(arguments)
        return dict(arguments)
    except (ValidationError, ValueError) as exc:
        raise ToolInputValidationError(tool.tool_id, str(exc)) from exc


def validate_tool_output(tool: Tool, data: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ToolOutputValidationError(tool.tool_id, "Tool output data must be a dict.")

    max_bytes = getattr(tool, "max_output_bytes", 65_536)
    encoded_size = len(json.dumps(data, ensure_ascii=False, default=str).encode("utf-8"))
    if encoded_size > max_bytes:
        raise ToolOutputValidationError(
            tool.tool_id,
            f"Output size {encoded_size} bytes exceeds limit of {max_bytes} bytes.",
        )

    output_model = getattr(tool, "output_model", None)
    if output_model is None:
        return data

    try:
        validated = output_model.model_validate(data)
        return validated.model_dump(exclude_none=False)
    except (ValidationError, ValueError) as exc:
        raise ToolOutputValidationError(tool.tool_id, str(exc)) from exc


def resolve_sandbox_path(workspace_root: str, relative_path: str) -> Path:
    if not relative_path or relative_path.startswith("/") or relative_path.startswith("\\"):
        raise ValueError("Absolute paths are not allowed.")

    root = Path(workspace_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    target = (root / relative_path).resolve()

    if target != root and root not in target.parents:
        raise ValueError("Path escapes the approved workspace sandbox.")

    return target
