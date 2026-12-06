from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.task import AgentTask, TaskEvent
from app.db.session import get_db
from app.schemas.task import TaskCreate, TaskResponse, TaskStatus

router = APIRouter(prefix="/tasks", tags=["tasks"])


@router.post("", response_model=TaskResponse, status_code=status.HTTP_202_ACCEPTED)
async def create_task(payload: TaskCreate, db: AsyncSession = Depends(get_db)):
    task = AgentTask(
        instruction=payload.instruction,
        status=TaskStatus.RECEIVED.value,
    )
    db.add(task)
    await db.flush()

    event = TaskEvent(
        task_id=task.id,
        event_type="task.received",
        actor="user",
        details_json={
            "input_mode": payload.input_mode,
            "language": payload.language,
            "execution_mode": payload.execution_mode,
        },
    )
    db.add(event)
    await db.commit()
    await db.refresh(task)

    return TaskResponse(
        task_id=UUID(task.id),
        status=TaskStatus(task.status),
        objective=task.objective,
        created_at=task.created_at,
    )


@router.get("", response_model=list[TaskResponse])
async def list_tasks(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(AgentTask).order_by(AgentTask.created_at.desc()).limit(20))
    tasks = result.scalars().all()
    return [
        TaskResponse(
            task_id=UUID(t.id),
            status=TaskStatus(t.status),
            objective=t.objective,
            created_at=t.created_at,
        )
        for t in tasks
    ]


@router.get("/{task_id}", response_model=TaskResponse)
async def get_task(task_id: UUID, db: AsyncSession = Depends(get_db)):
    task = await db.get(AgentTask, str(task_id))
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "TASK_NOT_FOUND", "message": "Task not found."},
        )
    return TaskResponse(
        task_id=UUID(task.id),
        status=TaskStatus(task.status),
        objective=task.objective,
        created_at=task.created_at,
    )
