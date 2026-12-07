from fastapi import APIRouter
from app.api.v1.routes import contacts, tasks, tools, vision

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(tasks.router)
api_router.include_router(tools.router)
api_router.include_router(vision.router)
api_router.include_router(contacts.router)


@api_router.get("/health", tags=["system"])
async def health_check():
    """Intentional public liveness endpoint. Exposes no secrets or internal state."""
    return {"status": "ok", "service": "NEXUS AI"}
