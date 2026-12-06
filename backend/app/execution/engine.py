from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.responder import synthesize_reply
from app.core.config import settings
from app.core.state_machine import validate_task_transition
from app.db.models.task import AgentTask, TaskEvent, TaskStep, utc_now
from app.execution.registry import tool_registry
from app.schemas.task import StepStatus, TaskStatus
from app.tools.base import ToolContext


async def execute_approved_task(task: AgentTask, db: AsyncSession) -> AgentTask:
    validate_task_transition(TaskStatus(task.status), TaskStatus.READY)
    task.status = TaskStatus.READY.value
    validate_task_transition(TaskStatus(task.status), TaskStatus.EXECUTING)
    task.status = TaskStatus.EXECUTING.value
    await db.flush()

    result = await db.execute(select(TaskStep).where(TaskStep.task_id == task.id))
    steps = result.scalars().all()

    succeeded = 0
    failed = 0
    step_outputs = []

    for step in steps:
        tool = tool_registry.get(step.tool_id)
        if not tool:
            step.status = StepStatus.FAILED.value
            step.error_code = "UNKNOWN_TOOL"
            failed += 1
            continue

        step.status = StepStatus.RUNNING.value
        step.started_at = utc_now()
        await db.flush()

        ctx = ToolContext(
            task_id=task.id,
            step_id=step.id,
            workspace_root=settings.workspace_root,
        )

        exec_result = await tool.execute(step.arguments_json, ctx)
        verified = await tool.verify(step.arguments_json, exec_result, ctx) if exec_result.success else False

        step.completed_at = utc_now()
        if exec_result.success and verified:
            step.status = StepStatus.SUCCEEDED.value
            step.verification_status = "verified"
            succeeded += 1
        else:
            step.status = StepStatus.FAILED.value
            step.verification_status = "failed"
            step.error_code = exec_result.error_code or "VERIFICATION_FAILED"
            failed += 1

        step_outputs.append(
            {
                "tool_id": step.tool_id,
                "status": step.status,
                "output": exec_result.data,
            }
        )

        db.add(
            TaskEvent(
                task_id=task.id,
                event_type="step.executed",
                actor="execution_engine",
                details_json={
                    "step_key": step.step_key,
                    "tool_id": step.tool_id,
                    "status": step.status,
                    "verification_status": step.verification_status,
                    "error_code": step.error_code,
                    "output": exec_result.data,
                },
            )
        )

    validate_task_transition(TaskStatus(task.status), TaskStatus.VERIFYING)
    task.status = TaskStatus.VERIFYING.value

    if failed == 0 and succeeded > 0:
        final_status = TaskStatus.COMPLETED
    elif succeeded > 0 and failed > 0:
        final_status = TaskStatus.PARTIALLY_COMPLETED
    else:
        final_status = TaskStatus.FAILED

    validate_task_transition(TaskStatus(task.status), final_status)
    task.status = final_status.value
    task.completed_at = utc_now()

    reply = await synthesize_reply(
        objective=getattr(task, "objective", "") or "",
        language=getattr(task, "language", "en_US") or "en_US",
        status=final_status.value,
        step_outputs=step_outputs,
    )

    db.add(
        TaskEvent(
            task_id=task.id,
            event_type=f"task.{final_status.value}",
            actor="execution_engine",
            details_json={"succeeded": succeeded, "failed": failed, "reply": reply},
        )
    )
    await db.commit()
    await db.refresh(task)
    return task
