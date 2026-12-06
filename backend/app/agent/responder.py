import json
import os
from typing import Any
import httpx

from app.core.config import settings


async def synthesize_reply(
    objective: str,
    language: str,
    status: str,
    step_outputs: list[dict[str, Any]],
) -> str:
    api_key = getattr(settings, "gemini_api_key", None) or os.getenv("GEMINI_API_KEY", "")
    model = getattr(settings, "gemini_model", None) or os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")

    lang_hint = "Bangla (Bengali)" if language.startswith("bn") else "English"
    prompt = (
        f"You are NEXUS AI, a concise personal voice assistant.\n"
        f"Reply in {lang_hint} in 1-2 short, natural sentences suitable for text-to-speech.\n"
        f"Do not use markdown, bullet points, or emojis.\n\n"
        f"User objective: {objective}\n"
        f"Task status: {status}\n"
        f"Tool outputs: {json.dumps(step_outputs, ensure_ascii=False)[:3000]}\n\n"
        f"Reply:"
    )

    if not api_key:
        return _fallback_reply(status, step_outputs)

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    try:
        async with httpx.AsyncClient(timeout=12.0) as client:
            res = await client.post(
                url,
                params={"key": api_key},
                json={"contents": [{"parts": [{"text": prompt}]}]},
            )
            if res.status_code == 200:
                data = res.json()
                text = (
                    data.get("candidates", [{}])[0]
                    .get("content", {})
                    .get("parts", [{}])[0]
                    .get("text", "")
                    .strip()
                )
                if text:
                    return text
    except Exception:
        pass

    return _fallback_reply(status, step_outputs)


def _fallback_reply(status: str, step_outputs: list[dict[str, Any]]) -> str:
    for item in step_outputs:
        content = (item.get("output") or {}).get("content")
        if content:
            return str(content)
    return f"Task {status}."
