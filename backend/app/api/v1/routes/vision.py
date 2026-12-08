import asyncio
import os
import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.core.config import settings
from app.core.security import AuthenticatedPrincipal, get_current_principal

router = APIRouter(
    prefix="/vision",
    tags=["vision"],
    dependencies=[Depends(get_current_principal)],
)


class VisionAnalyzeRequest(BaseModel):
    image_base64: str = Field(..., min_length=10, max_length=6_000_000)
    mime_type: str = "image/jpeg"
    prompt: str = "Describe what you see clearly and extract any important text or action items."
    language: str = "en_US"


class VisionAnalyzeResponse(BaseModel):
    analysis: str


@router.post("/analyze", response_model=VisionAnalyzeResponse)
async def analyze_image(req: VisionAnalyzeRequest) -> VisionAnalyzeResponse:
    api_key = getattr(settings, "gemini_api_key", None) or os.getenv("GEMINI_API_KEY", "")
    primary_model = getattr(settings, "gemini_model", None) or os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")

    if not api_key:
        raise HTTPException(status_code=500, detail="GEMINI_API_KEY is not configured.")

    lang_hint = (
        "Respond in natural Bangla (Bengali)."
        if req.language.startswith("bn")
        else "Respond in clear, concise English."
    )
    full_prompt = (
        f"{req.prompt.strip()}\n\n"
        f"{lang_hint} Keep the response concise and direct for a mobile voice assistant."
    )

    payload = {
        "contents": [
            {
                "parts": [
                    {"text": full_prompt},
                    {
                        "inline_data": {
                            "mime_type": req.mime_type,
                            "data": req.image_base64,
                        }
                    },
                ]
            }
        ]
    }

    models_to_try = list(dict.fromkeys([primary_model, "gemini-2.5-flash"]))
    last_res = None

    async with httpx.AsyncClient(timeout=45.0) as client:
        for model in models_to_try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
            for attempt in range(2):
                res = await client.post(url, params={"key": api_key}, json=payload)
                last_res = res
                if res.status_code == 200:
                    data = res.json()
                    try:
                        text = data["candidates"][0]["content"]["parts"][0]["text"].strip()
                    except (KeyError, IndexError, TypeError) as exc:
                        raise HTTPException(status_code=502, detail=f"Unexpected Gemini response: {exc}") from exc
                    return VisionAnalyzeResponse(analysis=text)
                if res.status_code in (429, 503) and attempt == 0:
                    await asyncio.sleep(1.5)
                    continue
                break

    raise HTTPException(
        status_code=502,
        detail={
            "code": "AI_PROVIDER_ERROR",
            "message": f"Gemini returned {last_res.status_code if last_res else 'unknown'}",
            "body": (last_res.text[:300] if last_res else ""),
        },
    )
