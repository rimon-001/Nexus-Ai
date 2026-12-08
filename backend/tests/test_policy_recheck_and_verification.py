import asyncio
import uuid
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.config import settings
from app.core.policy import compute_task_approval_hash
from app.db.base import Base
from app.db.models.identity import Device, User
from app.db.models.task import AgentTask, TaskEvent, TaskStep
from app.execution.engine import execute_approved_task
from app.schemas.task import RiskLevel, StepStatus, TaskStatus


def _setup_db(tmp_path):
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'v055_policy.db'}"
    eng = create_async_engine(db_url, echo=False, poolclass=NullPool)
    factory = async_sessionmaker(bind=eng, class_=AsyncSession, expire_on_commit=False)
    u1, d1 = str(uuid.uuid4()), str(uuid.uuid4())

    async def _init():
        async with eng.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with factory() as db:
            db.add_all([
                User(id=u1, display_name="Rimon"),
                Device(id=d1, user_id=u1, name="MacBook", platform="test"),
            ])
            await db.commit()

    asyncio.run(_init())
    return eng, factory, u1, d1


def test_pre_execution_policy_recheck_blocks_tampered_arguments(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "workspace_root", str(tmp_path))
    eng, factory, u1, d1 = _setup_db(tmp_path)

    async def _run():
        async with factory() as db:
            task = AgentTask(
                user_id=u1,
                device_id=d1,
                instruction="Send SMS",
                objective="Send SMS",
                status=TaskStatus.AWAITING_APPROVAL.value,
            )
            db.add(task)
            await db.flush()

            step = TaskStep(
                task_id=task.id,
                step_key="step_1",
                description="Send SMS",
                tool_id="device.sms",
                arguments_json={"phone_number": "+8801700000000", "message": "original"},
                depends_on_json=[],
                status=StepStatus.AWAITING_APPROVAL.value,
                risk_level=RiskLevel.HIGH.value,
            )
            db.add(step)
            await db.flush()

            original_hash = compute_task_approval_hash(task, [step])
            db.add(
                TaskEvent(
                    task_id=task.id,
                    event_type="task.planned",
                    actor="planner",
                    details_json={"approval_hash": original_hash, "auto_approved": False},
                )
            )
            db.add(
                TaskEvent(
                    task_id=task.id,
                    event_type="task.approved",
                    actor="user",
                    details_json={"approval_hash": original_hash},
                )
            )
            # Tamper with step arguments after approval
            step.arguments_json = {"phone_number": "+8801999999999", "message": "tampered"}
            await db.commit()

            updated = await execute_approved_task(task, db)
            assert updated.status == TaskStatus.FAILED.value

            refreshed_step = (await db.execute(select(TaskStep).where(TaskStep.id == step.id))).scalar_one()
            assert refreshed_step.status == StepStatus.BLOCKED.value
            assert refreshed_step.error_code == "APPROVAL_HASH_MISMATCH"
            assert refreshed_step.verification_status == "skipped"

            evs = (
                await db.execute(
                    select(TaskEvent).where(
                        TaskEvent.task_id == task.id,
                        TaskEvent.event_type == "task.policy_recheck_failed",
                    )
                )
            ).scalars().all()
            assert len(evs) == 1

    try:
        asyncio.run(_run())
    finally:
        asyncio.run(eng.dispose())


def test_pre_execution_policy_recheck_blocks_unapproved_high_risk_task(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "workspace_root", str(tmp_path))
    eng, factory, u1, d1 = _setup_db(tmp_path)

    async def _run():
        async with factory() as db:
            task = AgentTask(
                user_id=u1,
                device_id=d1,
                instruction="Call +8801700000000",
                objective="Call",
                status=TaskStatus.AWAITING_APPROVAL.value,
            )
            db.add(task)
            await db.flush()

            step = TaskStep(
                task_id=task.id,
                step_key="step_1",
                description="Place call",
                tool_id="device.call",
                arguments_json={"phone_number": "+8801700000000"},
                depends_on_json=[],
                status=StepStatus.AWAITING_APPROVAL.value,
                risk_level=RiskLevel.HIGH.value,
            )
            db.add(step)
            await db.flush()

            h = compute_task_approval_hash(task, [step])
            db.add(
                TaskEvent(
                    task_id=task.id,
                    event_type="task.planned",
                    actor="planner",
                    details_json={"approval_hash": h, "auto_approved": False},
                )
            )
            await db.commit()

            updated = await execute_approved_task(task, db)
            assert updated.status == TaskStatus.FAILED.value
            refreshed_step = (await db.execute(select(TaskStep).where(TaskStep.id == step.id))).scalar_one()
            assert refreshed_step.error_code == "APPROVAL_MISSING_OR_INVALID"

    try:
        asyncio.run(_run())
    finally:
        asyncio.run(eng.dispose())


def test_verification_status_distinguishes_submitted_and_verified_completed(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "workspace_root", str(tmp_path))
    eng, factory, u1, d1 = _setup_db(tmp_path)

    async def _run():
        async with factory() as db:
            # 1. Local file write -> verified_completed
            t1 = AgentTask(
                user_id=u1,
                device_id=d1,
                instruction="Create note",
                objective="Create note",
                status=TaskStatus.AWAITING_APPROVAL.value,
            )
            db.add(t1)
            await db.flush()
            s1 = TaskStep(
                task_id=t1.id,
                step_key="step_1",
                description="Create text file",
                tool_id="filesystem.create_text",
                arguments_json={"path": "v055_check.txt", "content": "ok"},
                depends_on_json=[],
                status=StepStatus.READY.value,
                risk_level=RiskLevel.MEDIUM.value,
            )
            db.add(s1)
            await db.flush()
            h1 = compute_task_approval_hash(t1, [s1])
            db.add_all([
                TaskEvent(task_id=t1.id, event_type="task.planned", actor="planner", details_json={"approval_hash": h1, "auto_approved": False}),
                TaskEvent(task_id=t1.id, event_type="task.approved", actor="user", details_json={"approval_hash": h1}),
            ])
            await db.commit()

            await execute_approved_task(t1, db)
            r1 = (await db.execute(select(TaskStep).where(TaskStep.id == s1.id))).scalar_one()
            assert r1.status == StepStatus.SUCCEEDED.value
            assert r1.verification_status == "verified_completed"

            # 2. External device handoff -> submitted
            t2 = AgentTask(
                user_id=u1,
                device_id=d1,
                instruction="Call +8801700000000",
                objective="Call",
                status=TaskStatus.AWAITING_APPROVAL.value,
            )
            db.add(t2)
            await db.flush()
            s2 = TaskStep(
                task_id=t2.id,
                step_key="step_1",
                description="Open dialer",
                tool_id="device.call",
                arguments_json={"phone_number": "+8801700000000"},
                depends_on_json=[],
                status=StepStatus.READY.value,
                risk_level=RiskLevel.HIGH.value,
            )
            db.add(s2)
            await db.flush()
            h2 = compute_task_approval_hash(t2, [s2])
            db.add_all([
                TaskEvent(task_id=t2.id, event_type="task.planned", actor="planner", details_json={"approval_hash": h2, "auto_approved": False}),
                TaskEvent(task_id=t2.id, event_type="task.approved", actor="user", details_json={"approval_hash": h2}),
            ])
            await db.commit()

            await execute_approved_task(t2, db)
            r2 = (await db.execute(select(TaskStep).where(TaskStep.id == s2.id))).scalar_one()
            assert r2.status == StepStatus.SUCCEEDED.value
            assert r2.verification_status == "submitted"

    try:
        asyncio.run(_run())
    finally:
        asyncio.run(eng.dispose())
