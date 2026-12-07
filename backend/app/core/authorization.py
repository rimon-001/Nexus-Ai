from uuid import UUID
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import AuthenticatedPrincipal
from app.db.models.task import AgentTask


def assert_owner(
    owner_user_id: str | None,
    principal: AuthenticatedPrincipal,
    *,
    not_found_code: str = "RESOURCE_NOT_FOUND",
    not_found_message: str = "Resource not found.",
) -> None:
    if not principal.user_id or owner_user_id != principal.user_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": not_found_code, "message": not_found_message},
        )


async def require_owned_task(
    db: AsyncSession,
    task_id: UUID | str,
    principal: AuthenticatedPrincipal,
) -> AgentTask:
    if not principal.user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Missing authenticated principal."},
        )

    result = await db.execute(
        select(AgentTask).where(
            AgentTask.id == str(task_id),
            AgentTask.user_id == principal.user_id,
        )
    )
    task = result.scalar_one_or_none()
    if task is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "TASK_NOT_FOUND", "message": "Task not found."},
        )
    return task
