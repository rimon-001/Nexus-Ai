import asyncio
import uuid
from fastapi.testclient import TestClient
from pydantic import BaseModel, ConfigDict, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.config import settings
from app.core.policy import compute_task_approval_hash
from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.db.base import Base
from app.context.conversation_context import ConversationContextManager
from app.db.models.identity import Device, User
from app.db.models.task import AgentTask, TaskEvent, TaskStep
from app.db.session import get_db
from app.execution.engine import execute_approved_task
from app.execution.registry import tool_registry
from app.main import app
from app.schemas.task import RiskLevel, StepStatus, TaskStatus
from app.tools.base import SideEffectClass, ToolContext, ToolResult


def _setup_db(tmp_path):
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'v051_sec.db'}"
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
    return eng, factory, AuthenticatedPrincipal(user_id=u1, device_id=d1, auth_method="test")


def test_sec01_execute_fails_closed_when_events_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "workspace_root", str(tmp_path))
    eng, factory, p1 = _setup_db(tmp_path)

    async def _run():
        async with factory() as db:
            task = AgentTask(
                user_id=p1.user_id,
                device_id=p1.device_id,
                instruction="Create secret file",
                objective="Create file",
                status=TaskStatus.AWAITING_APPROVAL.value,
            )
            db.add(task)
            await db.flush()
            step = TaskStep(
                task_id=task.id,
                step_key="step_1",
                description="Create text",
                tool_id="filesystem.create_text",
                arguments_json={"path": "should_not_exist.txt", "content": "nope"},
                depends_on_json=[],
                status=StepStatus.AWAITING_APPROVAL.value,
                risk_level=RiskLevel.MEDIUM.value,
            )
            db.add(step)
            await db.commit()

            # Zero TaskEvents exist -> must FAIL CLOSED (SEC-01)
            finished = await execute_approved_task(task, db)
            assert finished.status == TaskStatus.FAILED.value
            refreshed = (await db.execute(select(TaskStep).where(TaskStep.id == step.id))).scalar_one()
            assert refreshed.status == StepStatus.BLOCKED.value
            assert refreshed.error_code == "APPROVAL_MISSING_OR_INVALID"
            assert not (tmp_path / "should_not_exist.txt").exists()

    try:
        asyncio.run(_run())
    finally:
        asyncio.run(eng.dispose())


def test_sec02_approve_requires_explicit_context_bound_approval_hash(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "app_env", "test")
    monkeypatch.setattr(settings, "workspace_root", str(tmp_path))
    eng, factory, p1 = _setup_db(tmp_path)

    async def _override_db():
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_current_principal] = lambda: p1
    try:
        client = TestClient(app)
        t_res = client.post("/api/v1/tasks", json={"instruction": "Create file sec02.txt with hello"})
        assert t_res.status_code == 202
        task_id = t_res.json()["task_id"]

        # Seed a planned HIGH-risk step directly
        async def _seed_plan():
            async with factory() as db:
                task = (await db.execute(select(AgentTask).where(AgentTask.id == task_id))).scalar_one()
                task.status = TaskStatus.AWAITING_APPROVAL.value
                task.objective = "Call contact"
                step = TaskStep(
                    task_id=task.id,
                    step_key="step_1",
                    description="Call",
                    tool_id="device.call",
                    arguments_json={"phone_number": "+8801700000000"},
                    depends_on_json=[],
                    status=StepStatus.AWAITING_APPROVAL.value,
                    risk_level=RiskLevel.HIGH.value,
                )
                db.add(step)
                await db.flush()
                h = compute_task_approval_hash(task, [step], execution_mode="supervised")
                db.add(
                    TaskEvent(
                        task_id=task.id,
                        event_type="task.planned",
                        actor="planner",
                        details_json={"approval_hash": h, "auto_approved": False},
                    )
                )
                await db.commit()
                return h

        valid_hash = asyncio.run(_seed_plan())

        # Omitting approval_hash must fail closed with 409 APPROVAL_HASH_REQUIRED
        missing = client.post(f"/api/v1/tasks/{task_id}/approve")
        assert missing.status_code == 409
        assert missing.json()["detail"]["code"] == "APPROVAL_HASH_REQUIRED"

        # Context-bound hash differs if task_id or user_id changes
        other_task = AgentTask(id=str(uuid.uuid4()), user_id=p1.user_id, device_id=p1.device_id, instruction="x")
        cross_task_hash = compute_task_approval_hash(
            other_task,
            [{"step_key": "step_1", "tool_id": "device.call", "arguments": {"phone_number": "+8801700000000"}, "depends_on": []}],
            execution_mode="supervised",
        )
        assert cross_task_hash != valid_hash

        # Supplying exact context-bound hash succeeds
        ok = client.post(f"/api/v1/tasks/{task_id}/approve", json={"approval_hash": valid_hash})
        assert ok.status_code == 200
        assert ok.json()["status"] == "completed"
    finally:
        app.dependency_overrides.clear()
        asyncio.run(eng.dispose())


def test_sec03_and_sec04_client_handoff_enum_and_validated_args_passed(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "workspace_root", str(tmp_path))
    eng, factory, p1 = _setup_db(tmp_path)

    class _CoerceInput(BaseModel):
        model_config = ConfigDict(extra="forbid")
        text: str

        @field_validator("text")
        @classmethod
        def _strip_upper(cls, v: str) -> str:
            return v.strip().upper()

    class _CoerceOutput(BaseModel):
        received: str

    class _CustomHandoffTool:
        tool_id = "custom.handoff_test"
        version = "1.0.0"
        description = "Test non-device client handoff tool"
        risk_level = RiskLevel.LOW
        input_model = _CoerceInput
        output_model = _CoerceOutput
        required_permissions = ()
        timeout_seconds = 5.0
        side_effect_class = SideEffectClass.CLIENT_HANDOFF
        idempotent = True
        max_output_bytes = 4096

        def validate_arguments(self, arguments):
            pass

        async def execute(self, arguments, context: ToolContext) -> ToolResult:
            return ToolResult(success=True, data={"received": arguments["text"]})

        async def verify(self, arguments, result: ToolResult, context: ToolContext) -> bool:
            return result.data.get("received") == "HELLO"

    tool_registry.register(_CustomHandoffTool())

    async def _run():
        async with factory() as db:
            task = AgentTask(
                user_id=p1.user_id,
                device_id=p1.device_id,
                instruction="Run handoff",
                objective="Run handoff",
                status=TaskStatus.AWAITING_APPROVAL.value,
            )
            db.add(task)
            await db.flush()
            step = TaskStep(
                task_id=task.id,
                step_key="step_1",
                description="Handoff",
                tool_id="custom.handoff_test",
                arguments_json={"text": "  hello  "},
                depends_on_json=[],
                status=StepStatus.READY.value,
                risk_level=RiskLevel.LOW.value,
            )
            db.add(step)
            await db.flush()
            h = compute_task_approval_hash(task, [step])
            db.add(
                TaskEvent(
                    task_id=task.id,
                    event_type="task.planned",
                    actor="planner",
                    details_json={"approval_hash": h, "auto_approved": True},
                )
            )
            await db.commit()

            await execute_approved_task(task, db)
            refreshed = (await db.execute(select(TaskStep).where(TaskStep.id == step.id))).scalar_one()
            # SEC-04: validated/coerced "HELLO" reached execute() & verify()
            assert refreshed.status == StepStatus.SUCCEEDED.value
            # SEC-03: non-device CLIENT_HANDOFF tool gets "submitted"
            assert refreshed.verification_status == "submitted"

    try:
        asyncio.run(_run())
    finally:
        tool_registry._tools.pop("custom.handoff_test", None)
        asyncio.run(eng.dispose())


def test_sec07_and_sec08_unsafe_blocked_on_legacy_plan_and_clarification_resume(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "app_env", "test")
    eng, factory, p1 = _setup_db(tmp_path)

    async def _override_db():
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_current_principal] = lambda: p1
    try:
        client = TestClient(app)

        # SEC-07: Legacy POST /tasks + /plan must block unsafe commands
        t_res = client.post("/api/v1/tasks", json={"instruction": "run bash command rm -rf /"})
        assert t_res.status_code == 202
        plan_res = client.post(f"/api/v1/tasks/{t_res.json()['task_id']}/plan")
        assert plan_res.status_code == 400
        assert plan_res.json()["detail"]["code"] == "UNSAFE_REQUEST"

        # SEC-08: Unsafe message during active clarification must be refused, not passed to clarifier
        async def _seed_pending():
            async with factory() as db:
                conv = await ConversationContextManager(db).resolve_conversation(
                    principal=p1,
                    conversation_id=None,
                    create_if_missing=True,
                )
                t = AgentTask(
                    user_id=p1.user_id,
                    device_id=p1.device_id,
                    conversation_id=conv.id,
                    instruction="Create a file",
                    status=TaskStatus.AWAITING_CLARIFICATION.value,
                )
                db.add(t)
                await db.commit()
                return conv.id

        conv_id = asyncio.run(_seed_pending())
        turn_res = client.post(
            "/api/v1/assistant/turn",
            json={"message": "execute bash command rm -rf /", "conversation_id": conv_id},
        )
        assert turn_res.status_code == 200
        assert turn_res.json()["mode"] == "refusal"
    finally:
        app.dependency_overrides.clear()
        asyncio.run(eng.dispose())
