import asyncio
import json
import re
from typing import Any
import httpx
from fastapi import HTTPException, status

from app.core.config import settings
from app.execution.registry import ToolRegistry
from app.schemas.plan import ExecutionPlan

_TEMPLATE_REF_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+)\s*\}\}")


def extract_template_step_refs(value: Any) -> set[str]:
    refs: set[str] = set()
    if isinstance(value, str):
        for match in _TEMPLATE_REF_RE.finditer(value):
            refs.add(match.group(1))
    elif isinstance(value, dict):
        for v in value.values():
            refs.update(extract_template_step_refs(v))
    elif isinstance(value, list):
        for item in value:
            refs.update(extract_template_step_refs(item))
    return refs


class PlanValidator:
    def validate(self, plan: ExecutionPlan, registry: ToolRegistry) -> None:
        if plan.requires_clarification:
            return
        if not plan.steps:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail={"code": "EMPTY_PLAN", "message": "Plan must contain at least one step."},
            )

        seen_ids: set[str] = set()
        step_order: list[str] = []
        for step in plan.steps:
            if step.step_id in seen_ids:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail={"code": "DUPLICATE_STEP_ID", "message": f"Duplicate step_id: {step.step_id}"},
                )
            seen_ids.add(step.step_id)
            step_order.append(step.step_id)

            tool = registry.get(step.tool_id)
            if not tool:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail={"code": "UNKNOWN_TOOL", "message": f"Unknown tool_id: {step.tool_id}"},
                )

            try:
                tool.validate_arguments(step.arguments)
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail={"code": "INVALID_TOOL_ARGUMENTS", "message": str(exc)},
                ) from exc

        graph: dict[str, set[str]] = {step.step_id: set() for step in plan.steps}
        for idx, step in enumerate(plan.steps):
            for dep in step.depends_on:
                if dep not in seen_ids or dep == step.step_id:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail={
                            "code": "INVALID_DEPENDENCY",
                            "message": f"Invalid dependency '{dep}' on '{step.step_id}'",
                        },
                    )
                graph[step.step_id].add(dep)

            for ref in extract_template_step_refs(step.arguments):
                if ref == "prev":
                    if idx == 0:
                        raise HTTPException(
                            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                            detail={
                                "code": "INVALID_TEMPLATE_REFERENCE",
                                "message": f"Step '{step.step_id}' cannot reference '{{{{prev.*}}}}' as the first step.",
                            },
                        )
                    graph[step.step_id].add(step_order[idx - 1])
                elif ref not in seen_ids or ref == step.step_id:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail={
                            "code": "INVALID_TEMPLATE_REFERENCE",
                            "message": f"Invalid template reference '{ref}' in '{step.step_id}'.",
                        },
                    )
                else:
                    graph[step.step_id].add(ref)

        # 3-color DFS cycle detection (0=unvisited, 1=visiting, 2=visited)
        color: dict[str, int] = {node: 0 for node in graph}

        def _has_cycle(node: str) -> bool:
            color[node] = 1
            for dep in graph[node]:
                if color[dep] == 1:
                    return True
                if color[dep] == 0 and _has_cycle(dep):
                    return True
            color[node] = 2
            return False

        for node in graph:
            if color[node] == 0 and _has_cycle(node):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail={
                        "code": "CYCLIC_DEPENDENCY",
                        "message": "Execution plan contains a cyclic dependency.",
                    },
                )


class GeminiPlanner:
    async def create_plan(self, instruction: str, tools_metadata: list[dict]) -> ExecutionPlan:
        if not settings.gemini_api_key:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={
                    "code": "MISSING_API_KEY",
                    "message": "Set GEMINI_API_KEY in backend/.env to enable AI planning.",
                },
            )

        system_prompt = (
            "You are the NEXUS AI planner. Convert the user's instruction into a strict JSON ExecutionPlan.\n"
            f"Available tools: {json.dumps(tools_metadata)}\n"
            "Rules:\n"
            "- Only use tool_id values from Available tools.\n"
            "- For filesystem.create_text, arguments must be {\"path\": \"relative/path.txt\", \"content\": \"...\"}.\n"
            "- For filesystem.read_text, arguments must be {\"path\": \"relative/path.txt\"}.\n"
            "- For filesystem.list_dir, arguments must be {\"path\": \".\"} or a relative subfolder.\n"
            "- For filesystem.append_text, arguments must be {\"path\": \"relative/path.txt\", \"content\": \"...\"}.\n"
            "- For memory.save_note, arguments must be {\"title\": \"short title\", \"content\": \"details\", \"tags\": [\"tag1\"]}.\n"
            "- For memory.search_notes, arguments must be {\"query\": \"keyword\"} (or empty string to list all).\n"
            "- For web.search, arguments must be {\"query\": \"search query\"}.\n"
            "- For device.open_url, arguments must be {\"url\": \"https://...\"}.\n"
            "- For device.call, arguments must be {\"phone_number\": \"+8801...\"}.\n"
            "- For device.sms, arguments must be {\"phone_number\": \"+8801...\", \"message\": \"...\"}.\n"
            "- You can chain multiple steps: reference an earlier step output in later arguments using {{<step_key>.content}} (e.g., {{step_1.content}}) and list that step_key in depends_on.\n"
            "- Return ONLY valid JSON matching this schema:\n"
            '{"objective": "string", "plan_version": 1, "requires_clarification": false, "clarification_question": null, '
            '"steps": [{"step_id": "step_1", "description": "string", "tool_id": "string", "arguments": {}, '
            '"depends_on": [], "expected_result": "string", "risk_level": "low|medium|high|restricted"}]}'
        )

        payload = {
            "contents": [{"parts": [{"text": f"{system_prompt}\n\nUser instruction: {instruction}"}]}],
            "generationConfig": {"responseMimeType": "application/json"},
        }

        models_to_try = list(dict.fromkeys([settings.gemini_model, "gemini-2.5-flash"]))
        resp = None
        data = None

        async with httpx.AsyncClient(timeout=30.0) as client:
            for model in models_to_try:
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
                for attempt in range(2):
                    resp = await client.post(url, params={"key": settings.gemini_api_key}, json=payload)
                    if resp.status_code == 200:
                        data = resp.json()
                        break
                    if resp.status_code in (429, 503) and attempt == 0:
                        await asyncio.sleep(1.5)
                        continue
                    break
                if data is not None:
                    break

        if data is None:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail={
                    "code": "AI_PROVIDER_ERROR",
                    "message": f"Gemini returned {resp.status_code if resp else 'unknown'}",
                },
            )

        try:
            raw_text = data["candidates"][0]["content"]["parts"][0]["text"]
            return ExecutionPlan.model_validate_json(raw_text)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail={"code": "MALFORMED_AI_PLAN", "message": f"AI returned invalid plan JSON: {exc}"},
            ) from exc


planner = GeminiPlanner()
plan_validator = PlanValidator()
