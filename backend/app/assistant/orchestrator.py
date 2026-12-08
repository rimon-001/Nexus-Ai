import inspect
from uuid import UUID
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.responder import generate_direct_reply
from app.assistant.intent import IntentGroup, classify_intent
from app.context.builder import ContextBuilder
from app.context.contact_resolver import ContactAliasResolver
from app.context.conversation_context import ConversationContextManager
from app.core.policy import (
    build_confirmation_summary,
    compute_approval_hash,
    get_authoritative_risk,
    requires_user_approval,
)
from app.core.security import AuthenticatedPrincipal
from app.core.state_machine import transition_task
from app.db.models.conversation import Conversation, MessageRole
from app.db.models.task import AgentTask, TaskEvent, TaskStep
from app.schemas.assistant import (
    AssistantTurnMode,
    AssistantTurnRequest,
    AssistantTurnResponse,
)
from app.schemas.task import StepStatus, TaskResponse, TaskStatus

MAX_PLAN_STEPS = 10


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


async def _require_owned_conversation(
    db: AsyncSession,
    principal: AuthenticatedPrincipal,
    conversation_id: str,
) -> Conversation:
    res = await db.execute(
        select(Conversation).where(
            Conversation.id == conversation_id,
            Conversation.owner_user_id == principal.user_id,
            Conversation.deleted_at.is_(None),
        )
    )
    conv = res.scalar_one_or_none()
    if conv is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "CONVERSATION_NOT_FOUND", "message": "Conversation not found."},
        )
    return conv


class AssistantOrchestrator:
    async def plan_existing_task(
        self,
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
        if len(plan.steps) > MAX_PLAN_STEPS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "code": "PLAN_STEP_LIMIT_EXCEEDED",
                    "message": f"Plan exceeds maximum allowed steps ({MAX_PLAN_STEPS}).",
                },
            )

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



    async def handle_turn(
        self,
        payload: AssistantTurnRequest,
        db: AsyncSession,
        principal: AuthenticatedPrincipal,
    ) -> AssistantTurnResponse:
        conv_id = str(payload.conversation_id) if payload.conversation_id else None
        if conv_id is not None:
            await _require_owned_conversation(db, principal, conv_id)

        intent = classify_intent(payload.message, language_hint=payload.language)

        # 1. Fail-closed refusal for unsafe/unsupported requests
        if intent.intent_group == IntentGroup.UNSUPPORTED_OR_UNSAFE:
            reply = (
                "আমি নিরাপদ অনুমোদিত টুল ছাড়া সিস্টেম বা ঝুঁকিপূর্ণ কমান্ড চালাতে পারি না।"
                if intent.detected_language == "bn"
                else "I cannot execute arbitrary shell commands or unsafe operations outside approved NEXUS tools."
            )
            return AssistantTurnResponse(
                mode=AssistantTurnMode.REFUSAL,
                reply=reply,
                intent=intent,
                conversation_id=payload.conversation_id,
            )

        # 2. Reserved engineering domain (full capability arrives in v0.6 / v0.7)
        if intent.domain == "engineering_reserved":
            reply = (
                "Aegis সিকিউরিটি অডিট এবং ইঞ্জিনিয়ারিং ডিবাগিং ফিচার v0.6 ও v0.7 সংস্করণে যুক্ত হবে।"
                if intent.detected_language == "bn"
                else "Aegis security auditing and engineering debugging are planned for NEXUS v0.6/v0.7 and are not active yet."
            )
            return AssistantTurnResponse(
                mode=AssistantTurnMode.RESERVED_INFO,
                reply=reply,
                intent=intent,
                conversation_id=payload.conversation_id,
            )

        # 3. Ambiguous / low-confidence request -> ask for clarification without creating a task
        if intent.needs_clarification:
            reply = intent.clarification_question or "Could you clarify what specific action or information you need?"
            return AssistantTurnResponse(
                mode=AssistantTurnMode.CLARIFICATION,
                reply=reply,
                intent=intent,
                conversation_id=payload.conversation_id,
            )

        # 4. Task status lookup (read-only, zero new tasks created)
        if intent.intent_group == IntentGroup.TASK_STATUS:
            rows = (
                await db.execute(
                    select(AgentTask)
                    .where(AgentTask.user_id == principal.user_id)
                    .order_by(AgentTask.created_at.desc())
                    .limit(5)
                )
            ).scalars().all()
            recent = [_task_response(t) for t in rows]
            if not recent:
                reply = (
                    "আপনার কোনো সাম্প্রতিক টাস্ক নেই।"
                    if intent.detected_language == "bn"
                    else "You have no recent tasks yet."
                )
            else:
                summary = ", ".join(
                    f"{t.objective or 'Task'} ({t.status.value})" for t in recent[:3]
                )
                reply = (
                    f"আপনার সাম্প্রতিক টাস্কগুলো: {summary}"
                    if intent.detected_language == "bn"
                    else f"Your recent tasks: {summary}."
                )
            return AssistantTurnResponse(
                mode=AssistantTurnMode.DIRECT_REPLY,
                reply=reply,
                intent=intent,
                conversation_id=payload.conversation_id,
                recent_tasks=recent,
            )

        # 5. Ordinary conversation / general question -> direct reply, zero task creation
        if intent.intent_group in (IntentGroup.CONVERSATION, IntentGroup.GENERAL_QUESTION):
            built_context = await ContextBuilder(db).build(
                principal=principal,
                instruction=payload.message,
                conversation_id=conv_id,
                session_data={"language": payload.language or intent.detected_language},
                resolved_entities=[],
            )
            reply = await generate_direct_reply(
                payload.message,
                intent.detected_language,
                built_context=built_context,
            )
            if conv_id is not None:
                conv_mgr = ConversationContextManager(db)
                await conv_mgr.append_message(
                    principal=principal,
                    conversation_id=conv_id,
                    role=MessageRole.USER,
                    content=payload.message,
                    metadata={"mode": "direct_reply", "intent": intent.intent_group.value},
                    commit=False,
                )
                await conv_mgr.append_message(
                    principal=principal,
                    conversation_id=conv_id,
                    role=MessageRole.ASSISTANT,
                    content=reply,
                    metadata={"mode": "direct_reply", "intent": intent.intent_group.value},
                    commit=False,
                )
                await db.commit()

            return AssistantTurnResponse(
                mode=AssistantTurnMode.DIRECT_REPLY,
                reply=reply,
                intent=intent,
                conversation_id=payload.conversation_id,
                task=None,
            )

        # 6. Actionable personal request -> create AgentTask and run unified planning/policy pipeline
        task = AgentTask(
            user_id=principal.user_id,
            device_id=principal.device_id,
            conversation_id=conv_id,
            instruction=payload.message,
            status=TaskStatus.RECEIVED.value,
        )
        db.add(task)
        await db.flush()

        db.add(
            TaskEvent(
                task_id=task.id,
                event_type="task.received",
                actor="assistant_orchestrator",
                details_json={
                    "input_mode": payload.input_mode,
                    "language": payload.language or intent.detected_language,
                    "execution_mode": payload.execution_mode,
                    "intent_group": intent.intent_group.value,
                },
            )
        )
        if conv_id is not None:
            await ConversationContextManager(db).append_message(
                principal=principal,
                conversation_id=conv_id,
                role=MessageRole.USER,
                content=payload.message,
                metadata={"task_id": task.id, "type": "task_instruction"},
                commit=False,
            )
        await db.flush()

        task_res = await self.plan_existing_task(task, db, principal)
        if task_res.status == TaskStatus.AWAITING_CLARIFICATION:
            return AssistantTurnResponse(
                mode=AssistantTurnMode.CLARIFICATION,
                reply=task_res.clarification_question or "Please clarify your request.",
                intent=intent,
                conversation_id=payload.conversation_id,
                task=task_res,
            )

        reply = task_res.objective or f"Task {task_res.status.value}."
        return AssistantTurnResponse(
            mode=AssistantTurnMode.TASK,
            reply=reply,
            intent=intent,
            conversation_id=payload.conversation_id,
            task=task_res,
        )


assistant_orchestrator = AssistantOrchestrator()
