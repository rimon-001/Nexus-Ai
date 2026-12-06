from typing import Any
import httpx
from pydantic import BaseModel, Field

from app.schemas.task import RiskLevel
from app.tools.base import ToolContext, ToolResult


class WebSearchArgs(BaseModel):
    query: str = Field(min_length=1, max_length=200)


class WebSearchTool:
    tool_id = "web.search"
    version = "1.0.0"
    description = "Search the web for quick facts, definitions, and summaries."
    risk_level = RiskLevel.LOW

    def validate_arguments(self, arguments: dict[str, Any]) -> None:
        WebSearchArgs.model_validate(arguments)

    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolResult:
        args = WebSearchArgs.model_validate(arguments)
        try:
            async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
                # 1. Try DuckDuckGo Instant Answer API
                ddg = await client.get(
                    "https://api.duckduckgo.com/",
                    params={"q": args.query, "format": "json", "no_html": 1, "skip_disambig": 1},
                )
                ddg_data = ddg.json()
                abstract = ddg_data.get("AbstractText") or ""
                source_url = ddg_data.get("AbstractURL") or ""

                # 2. Fallback to Wikipedia OpenSearch if DDG abstract is empty
                if not abstract:
                    wiki = await client.get(
                        "https://en.wikipedia.org/w/api.php",
                        params={
                            "action": "query",
                            "list": "search",
                            "srsearch": args.query,
                            "srlimit": 3,
                            "format": "json",
                        },
                        headers={"User-Agent": "NEXUS-AI/0.1"},
                    )
                    hits = wiki.json().get("query", {}).get("search", [])
                    if hits:
                        top = hits[0]
                        title = top["title"]
                        snippet = (
                            top["snippet"]
                            .replace('<span class="searchmatch">', "")
                            .replace("</span>", "")
                        )
                        abstract = f"{title}: {snippet}"
                        source_url = f"https://en.wikipedia.org/wiki/{title.replace(' ', '_')}"

                if not abstract:
                    return ToolResult(
                        success=True,
                        data={"query": args.query, "content": f"No quick web result found for {args.query}."},
                    )

                return ToolResult(
                    success=True,
                    data={
                        "query": args.query,
                        "content": abstract,
                        "source": source_url,
                    },
                )
        except Exception:
            return ToolResult(success=False, data={}, error_code="WEB_SEARCH_FAILED")

    async def verify(self, arguments: dict[str, Any], result: ToolResult, context: ToolContext) -> bool:
        return result.success and "content" in result.data
