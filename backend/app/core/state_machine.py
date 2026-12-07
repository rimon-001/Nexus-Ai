from typing import Protocol
from fastapi import HTTPException, status
from app.schemas.task import TaskStatus

ALLOWED_TASK_TRANSITIONS: dict[TaskStatus, set[TaskStatus]] = {
    TaskStatus.RECEIVED: {TaskStatus.UNDERSTANDING, TaskStatus.CANCELLED},
    TaskStatus.UNDERSTANDING: {TaskStatus.PLANNING, TaskStatus.FAILED, TaskStatus.CANCELLED},
    TaskStatus.PLANNING: {TaskStatus.VALIDATING, TaskStatus.FAILED, TaskStatus.CANCELLED},
    TaskStatus.VALIDATING: {
        TaskStatus.AWAITING_APPROVAL,
        TaskStatus.AWAITING_CLARIFICATION,
        TaskStatus.READY,
        TaskStatus.FAILED,
        TaskStatus.CANCELLED,
    },
    TaskStatus.AWAITING_CLARIFICATION: {
        TaskStatus.UNDERSTANDING,
        TaskStatus.CANCELLED,
        TaskStatus.FAILED,
    },
    TaskStatus.AWAITING_APPROVAL: {TaskStatus.READY, TaskStatus.CANCELLED, TaskStatus.FAILED},
    TaskStatus.READY: {TaskStatus.EXECUTING, TaskStatus.CANCELLED},
    TaskStatus.EXECUTING: {TaskStatus.VERIFYING, TaskStatus.FAILED, TaskStatus.CANCELLED},
    TaskStatus.VERIFYING: {
        TaskStatus.COMPLETED,
        TaskStatus.PARTIALLY_COMPLETED,
        TaskStatus.FAILED,
    },
    TaskStatus.COMPLETED: set(),
    TaskStatus.PARTIALLY_COMPLETED: set(),
    TaskStatus.FAILED: set(),
    TaskStatus.CANCELLED: set(),
}


class _HasStatus(Protocol):
    status: str


def validate_task_transition(current: TaskStatus, target: TaskStatus) -> None:
    if target not in ALLOWED_TASK_TRANSITIONS.get(current, set()):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "INVALID_STATE_TRANSITION",
                "message": f"Cannot transition task from '{current.value}' to '{target.value}'.",
            },
        )


def transition_task(task: _HasStatus, target: TaskStatus) -> TaskStatus:
    current = TaskStatus(task.status)
    validate_task_transition(current, target)
    task.status = target.value
    return target
