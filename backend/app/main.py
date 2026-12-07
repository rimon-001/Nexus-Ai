from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import inspect

from app.api.v1.router import api_router
from app.core.config import settings
from app.db.models import contact as _contact_models  # noqa: F401
from app.db.models import conversation as _conversation_models  # noqa: F401
from app.db.models import identity as _identity_models  # noqa: F401
from app.db.models import memory as _memory_models  # noqa: F401
from app.db.models import task as _task_models  # noqa: F401
from app.db.models.identity import ensure_default_principal
from app.db.session import AsyncSessionLocal, engine


async def _ensure_migrated_principal() -> None:
    async with engine.connect() as conn:
        has_users_table = await conn.run_sync(
            lambda sync_conn: inspect(sync_conn).has_table("users")
        )
    if not has_users_table:
        raise RuntimeError(
            "Database schema is not initialized. Run 'alembic upgrade head' before starting NEXUS AI."
        )

    async with AsyncSessionLocal() as session:
        await ensure_default_principal(session)
        await session.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    await _ensure_migrated_principal()
    yield


app = FastAPI(title=settings.app_name, lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-NEXUS-KEY"],
)


@app.get("/health", tags=["health"])
async def health_check():
    """Intentional public liveness endpoint. Exposes no secrets or internal state."""
    return {"status": "ok"}


app.include_router(api_router)
