import asyncio
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.agent.planner import plan_validator, planner
from app.core.config import settings
from app.core.policy import compute_approval_hash, get_authoritative_risk
from app.db.base import Base
from app.db.models.identity import DEFAULT_LOCAL_USER_ID, ensure_default_principal
from app.db.models.task import AgentTask, TaskStep
from app.db.session import get_db
import app.execution.engine as execution_engine
from app.execution.engine import execute_approved_task
from app.execution.registry import tool_registry
from app.main import app
from app.schemas.plan import ExecutionPlan, PlanStep
from app.schemas.task import RiskLevel, StepStatus, TaskStatus
from app.tools.base import ToolContext, ToolResult



from sqlalchemy import select as _v051_select
from app.core.policy import compute_task_approval_hash as _v051_compute_hash
from app.db.models.task import TaskEvent as _v051_TaskEvent, TaskStep as _v051_TaskStep


async def _seed_valid_policy_events(db, task):
    steps = list(
        (await db.execute(_v051_select(_v051_TaskStep).where(_v051_TaskStep.task_id == task.id))).scalars().all()
    )
    h = _v051_compute_hash(task, steps)
    db.add(
        _v051_TaskEvent(
            task_id=task.id,
            event_type="task.planned",
            actor="planner",
            details_json={"approval_hash": h, "auto_approved": False},
        )
    )
    db.add(
        _v051_TaskEvent(
            task_id=task.id,
            event_type="task.approved",
            actor="user",
            details_json={"approval_hash": h},
        )
    )
    await db.flush()

@pytest.fixture()
def test_env(tmp_path, monkeypatch):
    test_key = "test-pr2-key"
    monkeypatch.setattr(settings, "nexus_api_key", test_key)
    monkeypatch.setattr(settings, "app_env", "test")
    monkeypatch.setattr(settings, "allow_insecure_test_auth", False)
    monkeypatch.setattr(settings, "workspace_root", str(tmp_path / "sandbox"))

    async def _fake_reply(*, objective, language, status, step_outputs):
        return f"Task {status}."

    monkeypatch.setattr(execution_engine, "synthesize_reply", _fake_reply)
    (tmp_path / "sandbox").mkdir(parents=True, exist_ok=True)

    db_url = f"sqlite+aiosqlite:///{tmp_path / 'test_pr2.db'}"
    test_engine = create_async_engine(db_url, echo=False, future=True, poolclass=NullPool)
    session_local = async_sessionmaker(bind=test_engine, class_=AsyncSession, expire_on_commit=False)

    async def _init():
        async with test_engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with session_local() as session:
            await ensure_default_principal(session)
            await session.commit()

    asyncio.run(_init())

    async def _override_get_db():
        async with session_local() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    try:
        yield {
            "client": TestClient(app, headers={"X-NEXUS-KEY": test_key}),
            "session_local": session_local,
            "sandbox": tmp_path / "sandbox",
        }
    finally:
        app.dependency_overrides.clear()
        asyncio.run(test_engine.dispose())


def test_cyclic_dependency_rejected():
    cyclic_plan = ExecutionPlan(
        objective="Cyclic test",
        steps=[
            PlanStep(
                step_id="step_1",
                description="Step 1",
                tool_id="filesystem.list_dir",
                arguments={"path": "."},
                depends_on=["step_2"],
                expected_result="list",
                risk_level=RiskLevel.LOW,
            ),
            PlanStep(
                step_id="step_2",
                description="Step 2",
                tool_id="filesystem.list_dir",
                arguments={"path": "."},
                depends_on=["step_1"],
                expected_result="list",
                risk_level=RiskLevel.LOW,
            ),
        ],
    )
    with pytest.raises(HTTPException) as exc:
        plan_validator.validate(cyclic_plan, tool_registry)
    assert exc.value.status_code == 422
    assert exc.value.detail["code"] == "CYCLIC_DEPENDENCY"


def test_failed_prerequisite_blocks_dependent_step_and_never_writes_raw_template(test_env, monkeypatch):
    async def _failing_search(self, arguments, context):
        return ToolResult(success=False, data={}, error_code="WEB_SEARCH_FAILED")

    web_tool = tool_registry.get("web.search")
    monkeypatch.setattr(type(web_tool), "execute", _failing_search)

    async def _run():
        async with test_env["session_local"]() as db:
            task = AgentTask(user_id=DEFAULT_LOCAL_USER_ID, instruction="Search and save", objective="Search and save", status=TaskStatus.AWAITING_APPROVAL.value)
            db.add(task)
            await db.flush()
            db.add(
                TaskStep(
                    task_id=task.id,
                    step_key="step_1",
                    description="Search",
                    tool_id="web.search",
                    arguments_json={"query": "FastAPI"},
                    depends_on_json=[],
                    status=StepStatus.AWAITING_APPROVAL.value,
                    risk_level=RiskLevel.LOW.value,
                )
            )
            db.add(
                TaskStep(
                    task_id=task.id,
                    step_key="step_2",
                    description="Save",
                    tool_id="filesystem.create_text",
                    arguments_json={"path": "fastapi.txt", "content": "{{step_1.content}}"},
                    depends_on_json=["step_1"],
                    status=StepStatus.AWAITING_APPROVAL.value,
                    risk_level=RiskLevel.MEDIUM.value,
                )
            )
            await db.commit()

            await _seed_valid_policy_events(db, task)
            finished = await execute_approved_task(task, db)
            steps = (await db.execute(select(TaskStep).where(TaskStep.task_id == task.id))).scalars().all()
            return finished.status, {s.step_key: (s.status, s.error_code) for s in steps}

    status_val, step_map = asyncio.run(_run())
    assert status_val == TaskStatus.FAILED.value
    assert step_map["step_1"] == (StepStatus.FAILED.value, "WEB_SEARCH_FAILED")
    assert step_map["step_2"] == (StepStatus.BLOCKED.value, "PREREQUISITE_FAILED")
    assert not (test_env["sandbox"] / "fastapi.txt").exists()


def test_independent_step_still_runs_when_unrelated_step_fails(test_env, monkeypatch):
    async def _failing_search(self, arguments, context):
        return ToolResult(success=False, data={}, error_code="WEB_SEARCH_FAILED")

    web_tool = tool_registry.get("web.search")
    monkeypatch.setattr(type(web_tool), "execute", _failing_search)

    async def _run():
        async with test_env["session_local"]() as db:
            task = AgentTask(user_id=DEFAULT_LOCAL_USER_ID, instruction="Two independent tasks", objective="Independent", status=TaskStatus.AWAITING_APPROVAL.value)
            db.add(task)
            await db.flush()
            db.add(
                TaskStep(
                    task_id=task.id,
                    step_key="step_1",
                    description="Failing search",
                    tool_id="web.search",
                    arguments_json={"query": "FastAPI"},
                    depends_on_json=[],
                    status=StepStatus.AWAITING_APPROVAL.value,
                    risk_level=RiskLevel.LOW.value,
                )
            )
            db.add(
                TaskStep(
                    task_id=task.id,
                    step_key="step_2",
                    description="Independent file write",
                    tool_id="filesystem.create_text",
                    arguments_json={"path": "ok.txt", "content": "independent"},
                    depends_on_json=[],
                    status=StepStatus.AWAITING_APPROVAL.value,
                    risk_level=RiskLevel.MEDIUM.value,
                )
            )
            await db.commit()

            await _seed_valid_policy_events(db, task)
            finished = await execute_approved_task(task, db)
            return finished.status

    assert asyncio.run(_run()) == TaskStatus.PARTIALLY_COMPLETED.value
    assert (test_env["sandbox"] / "ok.txt").read_text(encoding="utf-8") == "independent"


def test_unresolved_template_field_fails_before_tool_write(test_env):
    async def _run():
        async with test_env["session_local"]() as db:
            task = AgentTask(user_id=DEFAULT_LOCAL_USER_ID, instruction="List and write bad field", objective="Bad template", status=TaskStatus.AWAITING_APPROVAL.value)
            db.add(task)
            await db.flush()
            db.add(
                TaskStep(
                    task_id=task.id,
                    step_key="step_1",
                    description="List dir",
                    tool_id="filesystem.list_dir",
                    arguments_json={"path": "."},
                    depends_on_json=[],
                    status=StepStatus.AWAITING_APPROVAL.value,
                    risk_level=RiskLevel.LOW.value,
                )
            )
            db.add(
                TaskStep(
                    task_id=task.id,
                    step_key="step_2",
                    description="Write missing field",
                    tool_id="filesystem.create_text",
                    arguments_json={"path": "bad.txt", "content": "{{step_1.nonexistent_field}}"},
                    depends_on_json=["step_1"],
                    status=StepStatus.AWAITING_APPROVAL.value,
                    risk_level=RiskLevel.MEDIUM.value,
                )
            )
            await db.commit()

            await _seed_valid_policy_events(db, task)
            finished = await execute_approved_task(task, db)
            steps = (await db.execute(select(TaskStep).where(TaskStep.task_id == task.id))).scalars().all()
            return finished.status, {s.step_key: (s.status, s.error_code) for s in steps}

    status_val, step_map = asyncio.run(_run())
    assert status_val == TaskStatus.PARTIALLY_COMPLETED.value
    assert step_map["step_2"] == (StepStatus.FAILED.value, "UNRESOLVED_TEMPLATE_REFERENCE")
    assert not (test_env["sandbox"] / "bad.txt").exists()


def test_step_timeout_handled_cleanly(test_env, monkeypatch):
    async def _slow_search(self, arguments, context):
        await asyncio.sleep(0.5)
        return ToolResult(success=True, data={"content": "late"})

    web_tool = tool_registry.get("web.search")
    monkeypatch.setattr(type(web_tool), "execute", _slow_search)

    async def _run():
        async with test_env["session_local"]() as db:
            task = AgentTask(user_id=DEFAULT_LOCAL_USER_ID, instruction="Slow search", objective="Timeout test", status=TaskStatus.AWAITING_APPROVAL.value)
            db.add(task)
            await db.flush()
            db.add(
                TaskStep(
                    task_id=task.id,
                    step_key="step_1",
                    description="Slow",
                    tool_id="web.search",
                    arguments_json={"query": "timeout"},
                    depends_on_json=[],
                    status=StepStatus.AWAITING_APPROVAL.value,
                    risk_level=RiskLevel.LOW.value,
                )
            )
            await db.commit()
            await _seed_valid_policy_events(db, task)
            finished = await execute_approved_task(task, db, step_timeout_seconds=0.05)
            step = (await db.execute(select(TaskStep).where(TaskStep.task_id == task.id))).scalar_one()
            return finished.status, step.error_code

    status_val, err = asyncio.run(_run())
    assert status_val == TaskStatus.FAILED.value
    assert err == "TOOL_TIMEOUT"


def test_memory_save_requires_approval_and_sms_approval_bound_to_payload(test_env, monkeypatch):
    assert get_authoritative_risk("memory.save_note") == RiskLevel.MEDIUM
    assert get_authoritative_risk("device.call") == RiskLevel.HIGH
    assert get_authoritative_risk("device.sms") == RiskLevel.HIGH

    sms_plan = ExecutionPlan(
        objective="Draft SMS to recipient",
        steps=[
            PlanStep(
                step_id="step_1",
                description="Draft SMS",
                tool_id="device.sms",
                arguments={"phone_number": "+8801700000000", "message": "Hello"},
                depends_on=[],
                expected_result="Open SMS composer",
                risk_level=RiskLevel.LOW,  # Planner tries to downgrade risk; policy overrides
            )
        ],
    )

    async def _fake_plan(self, instruction, tools_metadata):
        return sms_plan

    monkeypatch.setattr(type(planner), "create_plan", _fake_plan)

    client = test_env["client"]
    created = client.post("/api/v1/tasks", json={"instruction": "Text +8801700000000 Hello"})
    assert created.status_code == 202
    task_id = created.json()["task_id"]

    planned = client.post(f"/api/v1/tasks/{task_id}/plan")
    assert planned.status_code == 200
    assert planned.json()["status"] == "awaiting_approval"
    approval_hash = planned.json()["approval_hash"]
    assert approval_hash

    # Wrong hash rejected
    bad_hash_res = client.post(f"/api/v1/tasks/{task_id}/approve", json={"approval_hash": "stale-hash"})
    assert bad_hash_res.status_code == 409
    assert bad_hash_res.json()["detail"]["code"] == "APPROVAL_INVALIDATED"

    # Mutating recipient in DB invalidates prior approval
    async def _tamper_recipient():
        async with test_env["session_local"]() as db:
            step = (await db.execute(select(TaskStep).where(TaskStep.task_id == task_id))).scalar_one()
            step.arguments_json = {"phone_number": "+8801999999999", "message": "Changed"}
            await db.commit()

    asyncio.run(_tamper_recipient())
    tampered_res = client.post(f"/api/v1/tasks/{task_id}/approve", json={"approval_hash": approval_hash})
    assert tampered_res.status_code == 409
    assert tampered_res.json()["detail"]["code"] == "APPROVAL_INVALIDATED"


def test_clarification_continuation_flow_and_device_semantics(test_env, monkeypatch):
    plans = iter(
        [
            ExecutionPlan(
                objective="Clarify SMS recipient",
                requires_clarification=True,
                clarification_question="Which phone number should I draft the SMS to?",
                steps=[],
            ),
            ExecutionPlan(
                objective="Draft SMS to +8801700000000",
                steps=[
                    PlanStep(
                        step_id="step_1",
                        description="Open SMS composer",
                        tool_id="device.sms",
                        arguments={"phone_number": "+8801700000000", "message": "Hi"},
                        depends_on=[],
                        expected_result="Composer opened",
                        risk_level=RiskLevel.HIGH,
                    )
                ],
            ),
        ]
    )

    async def _fake_plan(self, instruction, tools_metadata):
        return next(plans)

    monkeypatch.setattr(type(planner), "create_plan", _fake_plan)

    client = test_env["client"]
    created = client.post("/api/v1/tasks", json={"instruction": "Send an SMS saying Hi"})
    task_id = created.json()["task_id"]

    first_plan = client.post(f"/api/v1/tasks/{task_id}/plan")
    assert first_plan.status_code == 200
    assert first_plan.json()["status"] == "awaiting_clarification"
    assert "phone number" in first_plan.json()["clarification_question"]

    clarified = client.post(f"/api/v1/tasks/{task_id}/clarify", json={"answer": "+8801700000000"})
    assert clarified.status_code == 200
    assert clarified.json()["status"] == "awaiting_approval"
    approval_hash = clarified.json()["approval_hash"]

    approved = client.post(f"/api/v1/tasks/{task_id}/approve", json={"approval_hash": approval_hash})
    assert approved.status_code == 200
    assert approved.json()["status"] == "completed"

    events = client.get(f"/api/v1/tasks/{task_id}/events").json()
    step_events = [e for e in events if e["event_type"] == "step.executed"]
    assert step_events[0]["details"]["output"]["client_action"]["delivery_status"] == "composer_opened"
    assert step_events[0]["details"]["output"]["client_action"]["requires_user_send"] is True
