from typing import Any

from app.tools.base import (
    SideEffectClass,
    Tool,
    UnknownToolError,
    validate_tool_input,
    validate_tool_output,
)
from app.tools.device.phone_actions import CallTool, OpenUrlTool, SmsTool
from app.tools.filesystem.append_text import AppendTextTool
from app.tools.filesystem.create_text import CreateTextTool
from app.tools.filesystem.list_dir import ListDirTool
from app.tools.filesystem.read_text import ReadTextTool
from app.tools.memory.save_note import SaveNoteTool
from app.tools.memory.search_notes import SearchNotesTool
from app.tools.web.search import WebSearchTool


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        self._tools[tool.tool_id] = tool

    def get(self, tool_id: str) -> Tool | None:
        return self._tools.get(tool_id)

    def require(self, tool_id: str) -> Tool:
        tool = self._tools.get(tool_id)
        if tool is None:
            raise UnknownToolError(tool_id)
        return tool

    def validate_input(
        self,
        tool_id: str,
        arguments: dict[str, Any],
        *,
        allow_templates: bool = False,
    ) -> dict[str, Any]:
        tool = self.require(tool_id)
        return validate_tool_input(tool, arguments, allow_templates=allow_templates)

    def validate_output(self, tool_id: str, data: dict[str, Any]) -> dict[str, Any]:
        tool = self.require(tool_id)
        return validate_tool_output(tool, data)

    def metadata(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for t in self._tools.values():
            input_model = getattr(t, "input_model", None)
            output_model = getattr(t, "output_model", None)
            side_effect = getattr(t, "side_effect_class", SideEffectClass.READ_ONLY)
            items.append(
                {
                    "tool_id": t.tool_id,
                    "version": t.version,
                    "description": t.description,
                    "risk_level": t.risk_level.value,
                    "required_permissions": list(getattr(t, "required_permissions", ())),
                    "timeout_seconds": float(getattr(t, "timeout_seconds", 30.0)),
                    "side_effect_class": side_effect.value if isinstance(side_effect, SideEffectClass) else str(side_effect),
                    "idempotent": bool(getattr(t, "idempotent", False)),
                    "max_output_bytes": int(getattr(t, "max_output_bytes", 65_536)),
                    "input_schema": input_model.model_json_schema() if input_model else {},
                    "output_schema": output_model.model_json_schema() if output_model else {},
                }
            )
        return items


tool_registry = ToolRegistry()
tool_registry.register(ReadTextTool())
tool_registry.register(CreateTextTool())
tool_registry.register(ListDirTool())
tool_registry.register(AppendTextTool())
tool_registry.register(SaveNoteTool())
tool_registry.register(SearchNotesTool())
tool_registry.register(WebSearchTool())
tool_registry.register(OpenUrlTool())
tool_registry.register(CallTool())
tool_registry.register(SmsTool())
