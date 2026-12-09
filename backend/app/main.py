from contextlib import asynccontextmanager
import time
import uuid
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import inspect

from app.api.v1.router import api_router
from app.core.config import settings
from app.core.logging import configure_logging
from app.db.models import contact as _contact_models  # noqa: F401
from app.db.models import conversation as _conversation_models  # noqa: F401
from app.db.models import identity as _identity_models  # noqa: F401
from app.db.models import memory as _memory_models  # noqa: F401
from app.db.models import aegis as _aegis_models  # noqa: F401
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


logger = configure_logging()

app = FastAPI(title=settings.app_name, lifespan=lifespan)


@app.middleware("http")
async def log_requests(request: Request, call_next):
    start = time.perf_counter()
    response = await call_next(request)
    duration_ms = round((time.perf_counter() - start) * 1000, 2)
    logger.info(
        "http_request",
        extra={
            "method": request.method,
            "path": request.url.path,
            "status_code": response.status_code,
            "duration_ms": duration_ms,
        },
    )
    return response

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




@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    request_id = str(uuid.uuid4())
    logger.exception(
        "unhandled_exception",
        extra={"request_id": request_id, "method": request.method, "path": request.url.path},
    )
    return JSONResponse(
        status_code=500,
        content={
            "detail": {
                "code": "INTERNAL_ERROR",
                "message": "An unexpected internal error occurred.",
                "request_id": request_id,
            }
        },
    )

app.include_router(api_router)
