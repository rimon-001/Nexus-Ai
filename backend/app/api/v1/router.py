from fastapi import APIRouter
from app.api.v1.routes import tasks, tools, vision

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(tasks.router)
api_router.include_router(tools.router)


@api_router.get("/health", tags=["system"])
async def health_check():
    return {"status": "ok", "service": "NEXUS AI"}
api_router.include_router(vision.router)
