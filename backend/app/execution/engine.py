import asyncio
import re
from collections import deque
from typing import Any
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.planner import extract_template_step_refs
from app.agent.responder import synthesize_reply
from app.core.config import settings
from app.core.policy import compute_task_approval_hash, requires_user_approval
from app.context.conversation_context import ConversationContextManager
from app.core.security import AuthenticatedPrincipal
from app.core.state_machine import transition_task
from app.db.models.conversation import MessageRole
from app.db.models.task import AgentTask, TaskEvent, TaskStep, utc_now
from app.execution.registry import tool_registry
from app.schemas.task import StepStatus, TaskStatus
from app.tools.base import (
    SideEffectClass,
    ToolContext,
    ToolInputValidationError,
    ToolOutputValidationError,
    ToolResult,
    UnknownToolError,
)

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


def _has_unresolved_templates(value: Any) -> bool:
    if isinstance(value, str):
        return _TEMPLATE_RE.search(value) is not None
    if isinstance(value, dict):
        return any(_has_unresolved_templates(v) for v in value.values())
    if isinstance(value, list):
        return any(_has_unresolved_templates(v) for v in value)
    return False


def _build_dependency_map(steps: list[TaskStep]) -> dict[str, set[str]]:
    step_keys = [s.step_key for s in steps]
    key_set = set(step_keys)
    deps_map: dict[str, set[str]] = {}
    for idx, step in enumerate(steps):
        deps = set(step.depends_on_json or [])
        for ref in extract_template_step_refs(step.arguments_json):
            if ref == "prev" and idx > 0:
                deps.add(step_keys[idx - 1])
            elif ref in key_set and ref != step.step_key:
                deps.add(ref)
        deps_map[step.step_key] = deps
    return deps_map


def _topological_order(steps: list[TaskStep], deps_map: dict[str, set[str]]) -> list[TaskStep] | None:
    step_by_key = {s.step_key: s for s in steps}
    in_degree = {s.step_key: len(deps_map[s.step_key]) for s in steps}
    dependents: dict[str, list[str]] = {s.step_key: [] for s in steps}

    for key, deps in deps_map.items():
        for dep in deps:
            if dep in dependents:
                dependents[dep].append(key)

    queue = deque(s.step_key for s in steps if in_degree[s.step_key] == 0)
    ordered: list[TaskStep] = []

    while queue:
        current = queue.popleft()
        ordered.append(step_by_key[current])
        for nxt in dependents[current]:
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                queue.append(nxt)

    if len(ordered) != len(steps):
        return None
    return ordered


async def _get_task_language(task_id: str, db: AsyncSession) -> str:
    res = await db.execute(
        select(TaskEvent)
        .where(TaskEvent.task_id == task_id, TaskEvent.event_type == "task.received")
        .order_by(TaskEvent.created_at.asc())
    )
    ev = res.scalars().first()
    if ev and isinstance(ev.details_json, dict) and ev.details_json.get("language"):
        return str(ev.details_json["language"])
    return "en_US"


async def _get_task_execution_mode(task_id: str, db: AsyncSession) -> str:
    res = await db.execute(
        select(TaskEvent)
        .where(TaskEvent.task_id == task_id, TaskEvent.event_type == "task.received")
        .order_by(TaskEvent.created_at.asc())
    )
    ev = res.scalars().first()
    if ev and isinstance(ev.details_json, dict) and ev.details_json.get("execution_mode"):
        return str(ev.details_json["execution_mode"])
    return "supervised"


async def _verify_pre_execution_policy(
    task: AgentTask,
    raw_steps: list[TaskStep],
    db: AsyncSession,
) -> tuple[bool, str | None, str]:
    execution_mode = await _get_task_execution_mode(task.id, db)
    current_hash = compute_task_approval_hash(task, raw_steps, execution_mode=execution_mode)
    needs_approval = requires_user_approval(raw_steps, tool_registry)

    planned_res = await db.execute(
        select(TaskEvent)
        .where(TaskEvent.task_id == task.id, TaskEvent.event_type == "task.planned")
        .order_by(TaskEvent.created_at.desc())
    )
    planned_ev = planned_res.scalars().first()

    # Fail closed: execution always requires a valid task.planned event with matching context-bound hash
    if planned_ev is None or not isinstance(planned_ev.details_json, dict):
        return False, "APPROVAL_MISSING_OR_INVALID", current_hash

    planned_hash = planned_ev.details_json.get("approval_hash")
    if not planned_hash or planned_hash != current_hash:
        return False, "APPROVAL_HASH_MISMATCH", current_hash

    approved_res = await db.execute(
        select(TaskEvent)
        .where(TaskEvent.task_id == task.id, TaskEvent.event_type == "task.approved")
        .order_by(TaskEvent.created_at.desc())
    )
    approved_ev = approved_res.scalars().first()

    if needs_approval:
        if approved_ev is None or not isinstance(approved_ev.details_json, dict):
            return False, "APPROVAL_MISSING_OR_INVALID", current_hash
        approved_hash = approved_ev.details_json.get("approval_hash")
        if not approved_hash or approved_hash != current_hash:
            return False, "APPROVAL_HASH_MISMATCH", current_hash
    elif approved_ev is not None and isinstance(approved_ev.details_json, dict):
        approved_hash = approved_ev.details_json.get("approval_hash")
        if approved_hash and approved_hash != current_hash:
            return False, "APPROVAL_HASH_MISMATCH", current_hash

    return True, None, current_hash


async def execute_approved_task(
    task: AgentTask,
    db: AsyncSession,
    *,
    step_timeout_seconds: float = 30.0,
) -> AgentTask:
    transition_task(task, TaskStatus.READY)
    transition_task(task, TaskStatus.EXECUTING)
    await db.flush()

    result = await db.execute(select(TaskStep).where(TaskStep.task_id == task.id))
    raw_steps = list(result.scalars().all())

    policy_ok, policy_err, current_hash = await _verify_pre_execution_policy(task, raw_steps, db)
    if not policy_ok:
        for step in raw_steps:
            step.status = StepStatus.BLOCKED.value
            step.verification_status = "skipped"
            step.error_code = policy_err or "POLICY_RECHECK_FAILED"
            step.completed_at = utc_now()
        transition_task(task, TaskStatus.FAILED)
        task.completed_at = utc_now()
        db.add(
            TaskEvent(
                task_id=task.id,
                event_type="task.policy_recheck_failed",
                actor="policy_engine",
                details_json={
                    "error_code": policy_err,
                    "approval_hash": current_hash,
                },
            )
        )
        await db.commit()
        await db.refresh(task)
        return task
    deps_map = _build_dependency_map(raw_steps)
    ordered_steps = _topological_order(raw_steps, deps_map)

    succeeded = 0
    failed = 0
    blocked = 0
    step_outputs: list[dict[str, Any]] = []
    step_data_map: dict[str, dict[str, Any]] = {}
    step_status_map: dict[str, StepStatus] = {}

    if ordered_steps is None:
        for step in raw_steps:
            step.status = StepStatus.BLOCKED.value
            step.verification_status = "skipped"
            step.error_code = "CYCLIC_DEPENDENCY"
            step.completed_at = utc_now()
            blocked += 1
            db.add(
                TaskEvent(
                    task_id=task.id,
                    event_type="step.blocked",
                    actor="execution_engine",
                    details_json={
                        "step_key": step.step_key,
                        "tool_id": step.tool_id,
                        "status": step.status,
                        "error_code": step.error_code,
                    },
                )
            )
    else:
        for step in ordered_steps:
            unmet_deps = [
                dep
                for dep in sorted(deps_map.get(step.step_key, set()))
                if step_status_map.get(dep) != StepStatus.SUCCEEDED
            ]
            if unmet_deps:
                step.status = StepStatus.BLOCKED.value
                step.verification_status = "skipped"
                step.error_code = "PREREQUISITE_FAILED"
                step.completed_at = utc_now()
                step_status_map[step.step_key] = StepStatus.BLOCKED
                step_data_map.pop("prev", None)
                blocked += 1
                step_outputs.append(
                    {
                        "step_key": step.step_key,
                        "tool_id": step.tool_id,
                        "status": step.status,
                        "output": {"blocked_by": unmet_deps},
                    }
                )
                db.add(
                    TaskEvent(
                        task_id=task.id,
                        event_type="step.blocked",
                        actor="execution_engine",
                        details_json={
                            "step_key": step.step_key,
                            "tool_id": step.tool_id,
                            "status": step.status,
                            "error_code": step.error_code,
                            "blocked_by": unmet_deps,
                        },
                    )
                )
                continue

            try:
                tool = tool_registry.require(step.tool_id)
            except UnknownToolError:
                step.status = StepStatus.FAILED.value
                step.verification_status = "failed"
                step.error_code = "UNKNOWN_TOOL"
                step.completed_at = utc_now()
                step_status_map[step.step_key] = StepStatus.FAILED
                step_data_map.pop("prev", None)
                failed += 1
                continue

            resolved_args = _resolve_templates(step.arguments_json, step_data_map)
            if _has_unresolved_templates(resolved_args):
                step.status = StepStatus.FAILED.value
                step.verification_status = "failed"
                step.error_code = "UNRESOLVED_TEMPLATE_REFERENCE"
                step.completed_at = utc_now()
                step_status_map[step.step_key] = StepStatus.FAILED
                step_data_map.pop("prev", None)
                failed += 1
                step_outputs.append(
                    {
                        "step_key": step.step_key,
                        "tool_id": step.tool_id,
                        "status": step.status,
                        "output": {},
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
                            "output": {},
                        },
                    )
                )
                continue

            try:
                validated_args = tool_registry.validate_input(step.tool_id, resolved_args, allow_templates=False)
            except ToolInputValidationError:
                step.status = StepStatus.FAILED.value
                step.verification_status = "failed"
                step.error_code = "INVALID_TOOL_ARGUMENTS"
                step.completed_at = utc_now()
                step_status_map[step.step_key] = StepStatus.FAILED
                step_data_map.pop("prev", None)
                failed += 1
                db.add(
                    TaskEvent(
                        task_id=task.id,
                        event_type="step.failed",
                        actor="execution_engine",
                        details_json={
                            "step_key": step.step_key,
                            "tool_id": step.tool_id,
                            "status": step.status,
                            "error_code": step.error_code,
                        },
                    )
                )
                continue

            step.status = StepStatus.RUNNING.value
            step.started_at = utc_now()
            await db.flush()

            ctx = ToolContext(
                task_id=task.id,
                step_id=step.id,
                workspace_root=settings.workspace_root,
                user_id=task.user_id,
                db=db,
            )

            effective_timeout = min(
                float(step_timeout_seconds),
                float(getattr(tool, "timeout_seconds", step_timeout_seconds)),
            )
            try:
                exec_result = await asyncio.wait_for(
                    tool.execute(validated_args, ctx),
                    timeout=effective_timeout,
                )
                if exec_result.success:
                    try:
                        tool_registry.validate_output(step.tool_id, exec_result.data)
                    except ToolOutputValidationError:
                        exec_result = ToolResult(
                            success=False,
                            data={},
                            error_code="INVALID_TOOL_OUTPUT",
                        )
                verified = (
                    await asyncio.wait_for(
                        tool.verify(validated_args, exec_result, ctx),
                        timeout=effective_timeout,
                    )
                    if exec_result.success
                    else False
                )
            except TimeoutError:
                exec_result = ToolResult(success=False, data={}, error_code="TOOL_TIMEOUT")
                verified = False
            except Exception:
                exec_result = ToolResult(success=False, data={}, error_code="TOOL_EXECUTION_ERROR")
                verified = False

            step.completed_at = utc_now()
            if exec_result.success and verified:
                step.status = StepStatus.SUCCEEDED.value
                is_external_handoff = (
                    getattr(tool, "side_effect_class", None) == SideEffectClass.CLIENT_HANDOFF
                    or step.tool_id.startswith("device.")
                    or (isinstance(exec_result.data, dict) and "device_action" in exec_result.data)
                )
                step.verification_status = "submitted" if is_external_handoff else "verified_completed"
                step_status_map[step.step_key] = StepStatus.SUCCEEDED
                succeeded += 1
                step_data_map[step.step_key] = exec_result.data
                step_data_map["prev"] = exec_result.data
            else:
                step.status = StepStatus.FAILED.value
                step.verification_status = "failed"
                step.error_code = exec_result.error_code or "VERIFICATION_FAILED"
                step_status_map[step.step_key] = StepStatus.FAILED
                step_data_map.pop("prev", None)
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

    transition_task(task, TaskStatus.VERIFYING)

    if failed == 0 and blocked == 0 and succeeded > 0:
        final_status = TaskStatus.COMPLETED
    elif succeeded > 0 and (failed > 0 or blocked > 0):
        final_status = TaskStatus.PARTIALLY_COMPLETED
    else:
        final_status = TaskStatus.FAILED

    transition_task(task, final_status)
    task.completed_at = utc_now()

    language = await _get_task_language(task.id, db)
    reply = await synthesize_reply(
        objective=task.objective or "",
        language=language,
        status=final_status.value,
        step_outputs=step_outputs,
    )

    db.add(
        TaskEvent(
            task_id=task.id,
            event_type=f"task.{final_status.value}",
            actor="execution_engine",
            details_json={
                "succeeded": succeeded,
                "failed": failed,
                "blocked": blocked,
                "reply": reply,
            },
        )
    )

    if task.conversation_id and task.user_id:
        conv_mgr = ConversationContextManager(db)
        principal = AuthenticatedPrincipal(user_id=task.user_id, device_id=task.device_id)
        tool_summaries = []
        for out in step_outputs:
            data = out.get("output") if isinstance(out.get("output"), dict) else {}
            snippet = str(data.get("content", ""))[:300]
            if snippet:
                tool_summaries.append(f"[{out.get('tool_id')}:{out.get('status')}] {snippet}")
        if tool_summaries:
            await conv_mgr.append_message(
                principal=principal,
                conversation_id=task.conversation_id,
                role=MessageRole.TOOL,
                content="\n".join(tool_summaries),
                metadata={"task_id": task.id},
                commit=False,
            )
        if reply:
            await conv_mgr.append_message(
                principal=principal,
                conversation_id=task.conversation_id,
                role=MessageRole.ASSISTANT,
                content=reply,
                metadata={"task_id": task.id, "status": final_status.value},
                commit=False,
            )
    await db.commit()
    await db.refresh(task)
    return task
