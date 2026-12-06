from uuid import UUID
from fastapi import APIRouter, Depends
from app.core.security import verify_api_key, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.state_machine import validate_task_transition
from app.db.models.task import AgentTask, TaskEvent, TaskStep, utc_now
from app.db.session import get_db
from app.schemas.task import (
    RiskLevel,
    StepStatus,
    TaskCreate,
    TaskEventResponse,
    TaskResponse,
    TaskStatus,
    TaskStepResponse,
)

router = APIRouter(prefix="/tasks", tags=["tasks"], dependencies=[Depends(verify_api_key)])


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


@router.get("/{task_id}/steps", response_model=list[TaskStepResponse])
async def get_task_steps(task_id: UUID, db: AsyncSession = Depends(get_db)):
    task = await db.get(AgentTask, str(task_id))
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "TASK_NOT_FOUND", "message": "Task not found."},
        )
    result = await db.execute(select(TaskStep).where(TaskStep.task_id == str(task_id)))
    steps = result.scalars().all()
    return [
        TaskStepResponse(
            step_id=UUID(s.id),
            step_key=s.step_key,
            description=s.description,
            tool_id=s.tool_id,
            status=StepStatus(s.status),
            risk_level=RiskLevel(s.risk_level),
            verification_status=s.verification_status,
            error_code=s.error_code,
        )
        for s in steps
    ]


@router.get("/{task_id}/events", response_model=list[TaskEventResponse])
async def get_task_events(task_id: UUID, db: AsyncSession = Depends(get_db)):
    task = await db.get(AgentTask, str(task_id))
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "TASK_NOT_FOUND", "message": "Task not found."},
        )
    result = await db.execute(
        select(TaskEvent).where(TaskEvent.task_id == str(task_id)).order_by(TaskEvent.created_at.asc())
    )
    events = result.scalars().all()
    return [
        TaskEventResponse(
            event_id=UUID(e.id),
            event_type=e.event_type,
            actor=e.actor,
            details=e.details_json,
            created_at=e.created_at,
        )
        for e in events
    ]


@router.post("/{task_id}/cancel", response_model=TaskResponse)
async def cancel_task(task_id: UUID, db: AsyncSession = Depends(get_db)):
    task = await db.get(AgentTask, str(task_id))
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "TASK_NOT_FOUND", "message": "Task not found."},
        )

    current_status = TaskStatus(task.status)
    validate_task_transition(current_status, TaskStatus.CANCELLED)

    task.status = TaskStatus.CANCELLED.value
    task.completed_at = utc_now()

    event = TaskEvent(
        task_id=task.id,
        event_type="task.cancelled",
        actor="user",
        details_json={"previous_status": current_status.value},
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


@router.post("/{task_id}/plan", response_model=TaskResponse)
async def plan_task(task_id: UUID, db: AsyncSession = Depends(get_db)):
    from app.agent.planner import plan_validator, planner
    from app.execution.registry import tool_registry

    task = await db.get(AgentTask, str(task_id))
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "TASK_NOT_FOUND", "message": "Task not found."},
        )

    validate_task_transition(TaskStatus(task.status), TaskStatus.UNDERSTANDING)
    task.status = TaskStatus.PLANNING.value
    await db.flush()

    plan = await planner.create_plan(task.instruction, tool_registry.metadata())
    plan_validator.validate(plan, tool_registry)

    from app.execution.engine import execute_approved_task

    task.objective = plan.objective
    task.plan_version = plan.plan_version

    all_low_risk = (
        not plan.requires_clarification
        and len(plan.steps) > 0
        and all(
            (tool := tool_registry.get(step.tool_id)) is not None
            and tool.risk_level == RiskLevel.LOW
            for step in plan.steps
        )
    )

    if plan.requires_clarification:
        task.status = TaskStatus.FAILED.value
    elif all_low_risk:
        task.status = TaskStatus.VALIDATING.value
    else:
        task.status = TaskStatus.AWAITING_APPROVAL.value

    for step in plan.steps:
        tool = tool_registry.get(step.tool_id)
        authoritative_risk = tool.risk_level.value if tool else step.risk_level.value
        db.add(
            TaskStep(
                task_id=task.id,
                step_key=step.step_id,
                description=step.description,
                tool_id=step.tool_id,
                arguments_json=step.arguments,
                depends_on_json=step.depends_on,
                status=StepStatus.READY.value if all_low_risk else StepStatus.AWAITING_APPROVAL.value,
                risk_level=authoritative_risk,
            )
        )

    db.add(
        TaskEvent(
            task_id=task.id,
            event_type="task.planned",
            actor="planner",
            details_json={
                "step_count": len(plan.steps),
                "objective": plan.objective,
                "auto_approved": all_low_risk,
            },
        )
    )

    if all_low_risk:
        db.add(
            TaskEvent(
                task_id=task.id,
                event_type="task.auto_approved",
                actor="policy_engine",
                details_json={"reason": "All steps are low-risk read-only tools."},
            )
        )
        await db.flush()
        task = await execute_approved_task(task, db)
    else:
        await db.commit()
        await db.refresh(task)

    return TaskResponse(
        task_id=UUID(task.id),
        status=TaskStatus(task.status),
        objective=task.objective,
        created_at=task.created_at,
    )


@router.post("/{task_id}/approve", response_model=TaskResponse)
async def approve_task(task_id: UUID, db: AsyncSession = Depends(get_db)):
    from app.execution.engine import execute_approved_task

    task = await db.get(AgentTask, str(task_id))
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "TASK_NOT_FOUND", "message": "Task not found."},
        )

    if TaskStatus(task.status) != TaskStatus.AWAITING_APPROVAL:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "NOT_AWAITING_APPROVAL", "message": f"Task is in '{task.status}' state."},
        )

    db.add(TaskEvent(task_id=task.id, event_type="task.approved", actor="user", details_json={}))
    await db.flush()

    task = await execute_approved_task(task, db)
    return TaskResponse(
        task_id=UUID(task.id),
        status=TaskStatus(task.status),
        objective=task.objective,
        created_at=task.created_at,
    )


@router.post("/{task_id}/reject", response_model=TaskResponse)
async def reject_task(task_id: UUID, db: AsyncSession = Depends(get_db)):
    task = await db.get(AgentTask, str(task_id))
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "TASK_NOT_FOUND", "message": "Task not found."},
        )

    if TaskStatus(task.status) != TaskStatus.AWAITING_APPROVAL:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "NOT_AWAITING_APPROVAL", "message": f"Task is in '{task.status}' state."},
        )

    validate_task_transition(TaskStatus(task.status), TaskStatus.CANCELLED)
    task.status = TaskStatus.CANCELLED.value
    task.completed_at = utc_now()

    result = await db.execute(select(TaskStep).where(TaskStep.task_id == task.id))
    for step in result.scalars().all():
        step.status = StepStatus.CANCELLED.value

    db.add(TaskEvent(task_id=task.id, event_type="task.rejected", actor="user", details_json={}))
    await db.commit()
    await db.refresh(task)

    return TaskResponse(
        task_id=UUID(task.id),
        status=TaskStatus(task.status),
        objective=task.objective,
        created_at=task.created_at,
    )
