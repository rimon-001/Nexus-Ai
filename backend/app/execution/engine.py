import re
from typing import Any
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.responder import synthesize_reply
from app.core.config import settings
from app.core.state_machine import validate_task_transition
from app.db.models.task import AgentTask, TaskEvent, TaskStep, utc_now
from app.execution.registry import tool_registry
from app.schemas.task import StepStatus, TaskStatus
from app.tools.base import ToolContext

_TEMPLATE_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+)\s*\}\}")


def _resolve_templates(value: Any, context_map: dict[str, dict[str, Any]]) -> Any:
    if isinstance(value, str):
        def _replace(match: re.Match) -> str:
            step_key, field = match.group(1), match.group(2)
            step_data = context_map.get(step_key)
            if isinstance(step_data, dict) and field in step_data:
                return str(step_data[field])
            return match.group(0)

        return _TEMPLATE_RE.sub(_replace, value)
    if isinstance(value, dict):
        return {k: _resolve_templates(v, context_map) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_templates(v, context_map) for v in value]
    return value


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
    step_data_map: dict[str, dict[str, Any]] = {}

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

        resolved_args = _resolve_templates(step.arguments_json, step_data_map)
        exec_result = await tool.execute(resolved_args, ctx)
        verified = await tool.verify(resolved_args, exec_result, ctx) if exec_result.success else False

        step.completed_at = utc_now()
        if exec_result.success and verified:
            step.status = StepStatus.SUCCEEDED.value
            step.verification_status = "verified"
            succeeded += 1
            step_data_map[step.step_key] = exec_result.data
            step_data_map["prev"] = exec_result.data
        else:
            step.status = StepStatus.FAILED.value
            step.verification_status = "failed"
            step.error_code = exec_result.error_code or "VERIFICATION_FAILED"
            failed += 1

        step_outputs.append(
            {
                "step_key": step.step_key,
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
