from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import inspect, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.routes import aegis_projects, assistant, contacts, conversations, memory, tasks, tools, vision
from app.db.session import get_db

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(assistant.router)
api_router.include_router(tasks.router)
api_router.include_router(tools.router)
api_router.include_router(vision.router)
api_router.include_router(contacts.router)
api_router.include_router(conversations.router)
api_router.include_router(memory.router)
api_router.include_router(aegis_projects.router)


@api_router.get("/health", tags=["system"])
async def health_check():
    """Intentional public liveness endpoint. Exposes no secrets or internal state."""
    return {"status": "ok", "service": "NEXUS AI"}


@api_router.get("/ready", tags=["system"])
async def readiness_check(db: AsyncSession = Depends(get_db)):
    """Readiness check verifying DB connectivity and Alembic schema state."""
    try:
        await db.execute(text("SELECT 1"))
        conn = await db.connection()
        has_alembic = await conn.run_sync(
            lambda sync_conn: inspect(sync_conn).has_table("alembic_version")
        )
        if not has_alembic:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={"code": "SCHEMA_NOT_MIGRATED", "message": "Alembic migrations have not been applied."},
            )
        rev = (await db.execute(text("SELECT version_num FROM alembic_version LIMIT 1"))).scalar_one_or_none()
        if not rev:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={"code": "MISSING_REVISION", "message": "No Alembic revision recorded."},
            )
        return {"status": "ready", "schema_revision": rev}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "DB_UNAVAILABLE", "message": f"Database readiness failed: {exc}"},
        ) from exc
