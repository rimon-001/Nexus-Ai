from app.tools.base import Tool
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

    def metadata(self) -> list[dict]:
        return [
            {
                "tool_id": t.tool_id,
                "version": t.version,
                "description": t.description,
                "risk_level": t.risk_level.value,
            }
            for t in self._tools.values()
        ]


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
