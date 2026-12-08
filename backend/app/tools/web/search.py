from typing import Any
from urllib.parse import quote
import httpx
from pydantic import BaseModel, ConfigDict, Field

from app.schemas.task import RiskLevel
from app.tools.base import SideEffectClass, ToolContext, ToolResult

HEADERS = {
    "User-Agent": "NEXUS-AI/0.2 (https://github.com/rimon-001/nexus-ai; personal-assistant)",
    "Accept": "application/json",
}


class WebSearchArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1, max_length=200)


class WebSearchOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str
    content: str
    source: str | None = None


class WebSearchTool:
    tool_id = "web.search"
    version = "1.1.0"
    description = "Search the web for quick facts, definitions, and summaries."
    risk_level = RiskLevel.LOW
    input_model = WebSearchArgs
    output_model = WebSearchOutput
    required_permissions = ("web.search",)
    timeout_seconds = 15.0
    side_effect_class = SideEffectClass.READ_ONLY
    idempotent = True
    max_output_bytes = 65_536

    def validate_arguments(self, arguments: dict[str, Any]) -> None:
        WebSearchArgs.model_validate(arguments)

    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolResult:
        args = WebSearchArgs.model_validate(arguments)
        abstract = ""
        source_url = ""
        errors: list[str] = []

        async with httpx.AsyncClient(timeout=12.0, follow_redirects=True, headers=HEADERS) as client:
            try:
                ddg = await client.get(
                    "https://api.duckduckgo.com/",
                    params={"q": args.query, "format": "json", "no_html": 1, "skip_disambig": 1},
                )
                if ddg.status_code == 200 and ddg.text.strip():
                    ddg_data = ddg.json()
                    abstract = (ddg_data.get("AbstractText") or "").strip()
                    source_url = (ddg_data.get("AbstractURL") or "").strip()
                    if not abstract:
                        for topic in ddg_data.get("RelatedTopics", []):
                            if isinstance(topic, dict) and topic.get("Text"):
                                abstract = topic["Text"].strip()
                                source_url = (topic.get("FirstURL") or "").strip()
                                break
            except Exception as exc:
                errors.append(f"ddg:{type(exc).__name__}")

            if not abstract:
                try:
                    wiki = await client.get(
                        "https://en.wikipedia.org/w/api.php",
                        params={
                            "action": "query",
                            "list": "search",
                            "srsearch": args.query,
                            "srlimit": 3,
                            "format": "json",
                        },
                    )
                    wiki.raise_for_status()
                    hits = wiki.json().get("query", {}).get("search", [])
                    if hits:
                        title = hits[0]["title"]
                        source_url = f"https://en.wikipedia.org/wiki/{quote(title.replace(' ', '_'))}"
                        summary_res = await client.get(
                            f"https://en.wikipedia.org/api/rest_v1/page/summary/{quote(title.replace(' ', '_'))}"
                        )
                        if summary_res.status_code == 200:
                            extract = (summary_res.json().get("extract") or "").strip()
                            if extract:
                                abstract = f"{title}: {extract}"
                        if not abstract:
                            snippet = (
                                hits[0]["snippet"]
                                .replace('<span class="searchmatch">', "")
                                .replace("</span>", "")
                            )
                            abstract = f"{title}: {snippet}"
                except Exception as exc:
                    errors.append(f"wiki:{type(exc).__name__}")

        if not abstract and len(errors) == 2:
            return ToolResult(
                success=False,
                data={"errors": errors},
                error_code="WEB_SEARCH_FAILED",
            )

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

    async def verify(self, arguments: dict[str, Any], result: ToolResult, context: ToolContext) -> bool:
        return result.success and "content" in result.data
