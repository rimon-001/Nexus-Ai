import inspect
from uuid import UUID
from fastapi import APIRouter, Body, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.context.builder import ContextBuilder
from app.context.contact_resolver import ContactAliasResolver
from app.context.conversation_context import ConversationContextManager
from app.core.authorization import require_owned_task
from app.core.policy import (
    build_confirmation_summary,
    compute_approval_hash,
    get_authoritative_risk,
    requires_user_approval,
)
from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.core.state_machine import transition_task
from app.db.models.conversation import MessageRole
from app.db.models.task import AgentTask, TaskEvent, TaskStep, utc_now
from app.db.session import get_db
from app.schemas.task import (
    RiskLevel,
    StepStatus,
    TaskApproveRequest,
    TaskClarifyRequest,
    TaskCreate,
    TaskEventResponse,
    TaskResponse,
    TaskStatus,
    TaskStepResponse,
)

router = APIRouter(prefix="/tasks", tags=["tasks"])


def _task_response(
    task: AgentTask,
    *,
    approval_hash: str | None = None,
    clarification_question: str | None = None,
) -> TaskResponse:
    return TaskResponse(
        task_id=UUID(task.id),
        status=TaskStatus(task.status),
        objective=task.objective,
        created_at=task.created_at,
        approval_hash=approval_hash,
        clarification_question=clarification_question,
        conversation_id=UUID(task.conversation_id) if task.conversation_id else None,
    )


async def _load_session_data(task_id: str, db: AsyncSession) -> dict:
    res = await db.execute(
        select(TaskEvent)
        .where(TaskEvent.task_id == task_id, TaskEvent.event_type == "task.received")
        .order_by(TaskEvent.created_at.asc())
    )
    ev = res.scalars().first()
    return dict(ev.details_json) if ev and isinstance(ev.details_json, dict) else {}


async def _run_planning(
    task: AgentTask,
    db: AsyncSession,
    principal: AuthenticatedPrincipal,
) -> TaskResponse:
    from app.agent.planner import plan_validator, planner
    from app.execution.engine import execute_approved_task
    from app.execution.registry import tool_registry

    transition_task(task, TaskStatus.UNDERSTANDING)
    transition_task(task, TaskStatus.PLANNING)
    await db.flush()

    session_data = await _load_session_data(task.id, db)

    # Resolve contact aliases only when a communication target name is referenced (no explicit phone number)
    resolved_entities: list[dict] = []
    contact_res = await ContactAliasResolver(db).resolve_from_instruction(
        principal=principal,
        instruction=task.instruction,
    )
    if contact_res is not None:
        if contact_res.status == "unauthorized":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "UNAUTHORIZED", "message": "Contact access requires authentication."},
            )
        if contact_res.status in ("ambiguous", "not_found"):
            transition_task(task, TaskStatus.VALIDATING)
            transition_task(task, TaskStatus.AWAITING_CLARIFICATION)
            if contact_res.status == "ambiguous":
                options = ", ".join(contact_res.candidate_names)
                question = (
                    f"Multiple contacts match '{contact_res.query}' ({options}). "
                    "Please specify the exact recipient name or phone number."
                )
            else:
                question = (
                    f"No saved contact found for '{contact_res.query}'. "
                    "Please provide the exact phone number or save the contact first."
                )
            task.objective = "Clarify contact recipient"
            db.add(
                TaskEvent(
                    task_id=task.id,
                    event_type="task.clarification_requested",
                    actor="contact_resolver",
                    details_json={
                        "question": question,
                        "contact_resolution_status": contact_res.status,
                        "candidate_count": len(contact_res.candidate_names),
                    },
                )
            )
            if task.conversation_id:
                await ConversationContextManager(db).append_message(
                    principal=principal,
                    conversation_id=task.conversation_id,
                    role=MessageRole.ASSISTANT,
                    content=question,
                    metadata={"task_id": task.id, "type": "clarification_question"},
                    commit=False,
                )
            await db.commit()
            await db.refresh(task)
            return _task_response(task, clarification_question=question)

        if contact_res.status == "resolved":
            resolved_entities.append(contact_res.to_resolved_entity())

    built_context = await ContextBuilder(db).build(
        principal=principal,
        instruction=task.instruction,
        conversation_id=task.conversation_id,
        session_data=session_data,
        resolved_entities=resolved_entities,
    )

    sig = inspect.signature(planner.create_plan)
    if "built_context" in sig.parameters:
        plan = await planner.create_plan(
            task.instruction,
            tool_registry.metadata(),
            built_context=built_context,
        )
    else:
        plan = await planner.create_plan(task.instruction, tool_registry.metadata())

    transition_task(task, TaskStatus.VALIDATING)
    plan_validator.validate(plan, tool_registry)

    task.objective = plan.objective
    task.plan_version = plan.plan_version

    if plan.requires_clarification:
        question = (plan.clarification_question or "Please clarify your request.").strip()
        transition_task(task, TaskStatus.AWAITING_CLARIFICATION)
        db.add(
            TaskEvent(
                task_id=task.id,
                event_type="task.clarification_requested",
                actor="planner",
                details_json={
                    "question": question,
                    "objective": plan.objective,
                    "context_selection": built_context.selection_metadata,
                },
            )
        )
        if task.conversation_id:
            await ConversationContextManager(db).append_message(
                principal=principal,
                conversation_id=task.conversation_id,
                role=MessageRole.ASSISTANT,
                content=question,
                metadata={"task_id": task.id, "type": "clarification_question"},
                commit=False,
            )
        await db.commit()
        await db.refresh(task)
        return _task_response(task, clarification_question=question)

    needs_approval = requires_user_approval(plan.steps, tool_registry)
    step_rows: list[TaskStep] = []
    for step in plan.steps:
        tool = tool_registry.get(step.tool_id)
        authoritative_risk = get_authoritative_risk(
            step.tool_id, tool.risk_level if tool else step.risk_level
        )
        row = TaskStep(
            task_id=task.id,
            step_key=step.step_id,
            description=step.description,
            tool_id=step.tool_id,
            arguments_json=step.arguments,
            depends_on_json=step.depends_on,
            status=StepStatus.AWAITING_APPROVAL.value if needs_approval else StepStatus.READY.value,
            risk_level=authoritative_risk.value,
        )
        db.add(row)
        step_rows.append(row)

    approval_hash = compute_approval_hash(step_rows)
    confirmation_summary = build_confirmation_summary(step_rows, tool_registry)

    db.add(
        TaskEvent(
            task_id=task.id,
            event_type="task.planned",
            actor="planner",
            details_json={
                "step_count": len(step_rows),
                "objective": plan.objective,
                "auto_approved": not needs_approval,
                "approval_hash": approval_hash,
                "confirmation_summary": confirmation_summary,
                "context_selection": built_context.selection_metadata,
            },
        )
    )

    if not needs_approval:
        db.add(
            TaskEvent(
                task_id=task.id,
                event_type="task.auto_approved",
                actor="policy_engine",
                details_json={
                    "reason": "All steps are low-risk read-only tools.",
                    "approval_hash": approval_hash,
                },
            )
        )
        await db.flush()
        task = await execute_approved_task(task, db)
    else:
        transition_task(task, TaskStatus.AWAITING_APPROVAL)
        await db.commit()
        await db.refresh(task)

    return _task_response(task, approval_hash=approval_hash)


@router.post("", response_model=TaskResponse, status_code=status.HTTP_202_ACCEPTED)
async def create_task(
    payload: TaskCreate,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    conv_id: str | None = None
    if payload.conversation_id is not None:
        conv = await ConversationContextManager(db).resolve_conversation(
            principal=principal,
            conversation_id=payload.conversation_id,
            create_if_missing=False,
        )
        assert conv is not None
        conv_id = conv.id

    task = AgentTask(
        user_id=principal.user_id,
        device_id=principal.device_id,
        conversation_id=conv_id,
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

    if conv_id is not None:
        await ConversationContextManager(db).append_message(
            principal=principal,
            conversation_id=conv_id,
            role=MessageRole.USER,
            content=payload.instruction,
            metadata={"task_id": task.id},
            commit=False,
        )

    await db.commit()
    await db.refresh(task)

    return _task_response(task)


@router.get("", response_model=list[TaskResponse])
async def list_tasks(
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    result = await db.execute(
        select(AgentTask)
        .where(AgentTask.user_id == principal.user_id)
        .order_by(AgentTask.created_at.desc())
        .limit(20)
    )
    return [_task_response(t) for t in result.scalars().all()]


@router.get("/{task_id}", response_model=TaskResponse)
async def get_task(
    task_id: UUID,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    task = await require_owned_task(db, task_id, principal)
    return _task_response(task)


@router.get("/{task_id}/steps", response_model=list[TaskStepResponse])
async def get_task_steps(
    task_id: UUID,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    await require_owned_task(db, task_id, principal)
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
            arguments=s.arguments_json,
            depends_on=list(s.depends_on_json or []),
        )
        for s in steps
    ]


@router.get("/{task_id}/events", response_model=list[TaskEventResponse])
async def get_task_events(
    task_id: UUID,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    await require_owned_task(db, task_id, principal)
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
async def cancel_task(
    task_id: UUID,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    task = await require_owned_task(db, task_id, principal)

    previous_status = task.status
    transition_task(task, TaskStatus.CANCELLED)
    task.completed_at = utc_now()

    event = TaskEvent(
        task_id=task.id,
        event_type="task.cancelled",
        actor="user",
        details_json={"previous_status": previous_status},
    )
    db.add(event)
    await db.commit()
    await db.refresh(task)

    return _task_response(task)


@router.post("/{task_id}/plan", response_model=TaskResponse)
async def plan_task(
    task_id: UUID,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    task = await require_owned_task(db, task_id, principal)
    return await _run_planning(task, db, principal)


@router.post("/{task_id}/clarify", response_model=TaskResponse)
async def clarify_task(
    task_id: UUID,
    payload: TaskClarifyRequest,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    task = await require_owned_task(db, task_id, principal)

    if TaskStatus(task.status) != TaskStatus.AWAITING_CLARIFICATION:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "NOT_AWAITING_CLARIFICATION",
                "message": f"Task is in '{task.status}' state.",
            },
        )

    answer = payload.answer.strip()
    task.instruction = f"{task.instruction}\n\nUser clarification: {answer}"
    db.add(
        TaskEvent(
            task_id=task.id,
            event_type="task.clarified",
            actor="user",
            details_json={"answer": answer},
        )
    )
    if task.conversation_id:
        await ConversationContextManager(db).append_message(
            principal=principal,
            conversation_id=task.conversation_id,
            role=MessageRole.USER,
            content=answer,
            metadata={"task_id": task.id, "type": "clarification_answer"},
            commit=False,
        )
    await db.flush()
    return await _run_planning(task, db, principal)


@router.post("/{task_id}/approve", response_model=TaskResponse)
async def approve_task(
    task_id: UUID,
    payload: TaskApproveRequest | None = Body(default=None),
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    from app.execution.engine import execute_approved_task

    task = await require_owned_task(db, task_id, principal)

    if TaskStatus(task.status) != TaskStatus.AWAITING_APPROVAL:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "NOT_AWAITING_APPROVAL", "message": f"Task is in '{task.status}' state."},
        )

    steps_res = await db.execute(select(TaskStep).where(TaskStep.task_id == task.id))
    steps = list(steps_res.scalars().all())
    current_hash = compute_approval_hash(steps)

    planned_res = await db.execute(
        select(TaskEvent)
        .where(TaskEvent.task_id == task.id, TaskEvent.event_type == "task.planned")
        .order_by(TaskEvent.created_at.desc())
    )
    planned_event = planned_res.scalars().first()
    planned_hash = (
        planned_event.details_json.get("approval_hash")
        if planned_event and isinstance(planned_event.details_json, dict)
        else None
    )

    supplied_hash = payload.approval_hash if payload else None
    if (planned_hash and current_hash != planned_hash) or (
        supplied_hash and supplied_hash != current_hash
    ):
        db.add(
            TaskEvent(
                task_id=task.id,
                event_type="task.approval_invalidated",
                actor="policy_engine",
                details_json={"reason": "Action payload changed since plan review."},
            )
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "APPROVAL_INVALIDATED",
                "message": "Action parameters changed since approval was requested. Re-plan required.",
            },
        )

    db.add(
        TaskEvent(
            task_id=task.id,
            event_type="task.approved",
            actor="user",
            details_json={"approval_hash": current_hash},
        )
    )
    await db.flush()

    task = await execute_approved_task(task, db)
    return _task_response(task, approval_hash=current_hash)


@router.post("/{task_id}/reject", response_model=TaskResponse)
async def reject_task(
    task_id: UUID,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    task = await require_owned_task(db, task_id, principal)

    if TaskStatus(task.status) != TaskStatus.AWAITING_APPROVAL:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "NOT_AWAITING_APPROVAL", "message": f"Task is in '{task.status}' state."},
        )

    transition_task(task, TaskStatus.CANCELLED)
    task.completed_at = utc_now()

    result = await db.execute(select(TaskStep).where(TaskStep.task_id == task.id))
    for step in result.scalars().all():
        step.status = StepStatus.CANCELLED.value

    db.add(TaskEvent(task_id=task.id, event_type="task.rejected", actor="user", details_json={}))
    await db.commit()
    await db.refresh(task)

    return _task_response(task)
