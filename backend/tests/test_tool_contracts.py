import asyncio
import uuid
import pytest
from fastapi.testclient import TestClient
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.config import settings
from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.db.base import Base
from app.db.models.identity import Device, User
from app.db.models.task import AgentTask, TaskStep
from app.execution.engine import execute_approved_task
from app.execution.registry import ToolRegistry, tool_registry
from app.main import app
from app.schemas.task import RiskLevel, StepStatus, TaskStatus
from app.tools.base import (
    SideEffectClass,
    ToolContext,
    ToolInputValidationError,
    ToolOutputValidationError,
    ToolResult,
    UnknownToolError,
)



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

def test_all_registered_tools_expose_complete_typed_contracts():
    meta = tool_registry.metadata()
    assert len(meta) == 10
    for item in meta:
        assert item["tool_id"]
        assert item["version"]
        assert item["description"]
        assert item["risk_level"] in {"low", "medium", "high", "restricted"}
        assert isinstance(item["required_permissions"], list) and len(item["required_permissions"]) >= 1
        assert item["timeout_seconds"] > 0
        assert item["side_effect_class"] in {"read_only", "local_mutation", "client_handoff"}
        assert isinstance(item["idempotent"], bool)
        assert item["max_output_bytes"] > 0
        assert "properties" in item["input_schema"]
        assert "properties" in item["output_schema"]


def test_unknown_tool_fails_closed():
    with pytest.raises(UnknownToolError):
        tool_registry.require("shell.exec")
    with pytest.raises(UnknownToolError):
        tool_registry.validate_input("shell.exec", {"cmd": "rm -rf /"})


def test_extra_and_invalid_arguments_are_rejected_and_templates_allowed_at_plan_time():
    # Unknown extra argument rejected
    with pytest.raises(ToolInputValidationError):
        tool_registry.validate_input("filesystem.read_text", {"path": "a.txt", "overwrite": True})

    # Missing required argument rejected
    with pytest.raises(ToolInputValidationError):
        tool_registry.validate_input("device.sms", {"message": "hi"})

    # Custom validator check (non-http URL rejected)
    with pytest.raises(ToolInputValidationError):
        tool_registry.validate_input("device.open_url", {"url": "javascript:alert(1)"})

    # Plan-time template placeholder allowed for valid keys, still rejects unknown keys
    validated = tool_registry.validate_input(
        "device.sms",
        {"phone_number": "+8801700000000", "message": "{{step_1.content}}"},
        allow_templates=True,
    )
    assert validated["message"] == "{{step_1.content}}"

    with pytest.raises(ToolInputValidationError):
        tool_registry.validate_input(
            "device.sms",
            {"phone_number": "+8801700000000", "message": "{{step_1.content}}", "injected": 1},
            allow_templates=True,
        )


def test_output_validation_rejects_malformed_and_oversized_payloads():
    with pytest.raises(ToolOutputValidationError):
        tool_registry.validate_output("filesystem.read_text", {"path": "a.txt"})  # missing content/size_bytes

    with pytest.raises(ToolOutputValidationError):
        tool_registry.validate_output(
            "device.open_url",
            {
                "client_action": {"type": "open_url", "uri": "https://example.com"},
                "content": "x" * 20_000,  # exceeds 16_384 max_output_bytes
            },
        )


def test_tools_endpoint_exposes_typed_contract_metadata(monkeypatch):
    monkeypatch.setattr(settings, "app_env", "test")
    app.dependency_overrides[get_current_principal] = lambda: AuthenticatedPrincipal(
        user_id="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        device_id="dddddddd-dddd-dddd-dddd-ddddddddddda",
    )
    try:
        client = TestClient(app)
        res = client.get("/api/v1/tools")
        assert res.status_code == 200
        tools = res.json()["tools"]
        assert len(tools) == 10
        sms = next(t for t in tools if t["tool_id"] == "device.sms")
        assert sms["side_effect_class"] == "client_handoff"
        assert "device.sms" in sms["required_permissions"]
        assert "input_schema" in sms and "output_schema" in sms
    finally:
        app.dependency_overrides.clear()


class _SlowArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    delay: float


class _SlowOut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ok: bool


class _SlowTool:
    tool_id = "test.slow_tool"
    version = "1.0.0"
    description = "Test slow tool"
    risk_level = RiskLevel.LOW
    input_model = _SlowArgs
    output_model = _SlowOut
    required_permissions = ("test.slow",)
    timeout_seconds = 0.05
    side_effect_class = SideEffectClass.READ_ONLY
    idempotent = True
    max_output_bytes = 1024

    def validate_arguments(self, arguments):
        _SlowArgs.model_validate(arguments)

    async def execute(self, arguments, context: ToolContext) -> ToolResult:
        await asyncio.sleep(arguments["delay"])
        return ToolResult(success=True, data={"ok": True})

    async def verify(self, arguments, result, context):
        return result.success


class _BadOutputTool(_SlowTool):
    tool_id = "test.bad_output_tool"
    timeout_seconds = 2.0

    async def execute(self, arguments, context: ToolContext) -> ToolResult:
        return ToolResult(success=True, data={"wrong_key": 123})


def test_engine_enforces_input_validation_per_tool_timeout_and_output_validation(tmp_path, monkeypatch):
    async def _run():
        db_url = f"sqlite+aiosqlite:///{tmp_path / 'contracts_engine.db'}"
        eng = create_async_engine(db_url, echo=False, poolclass=NullPool)
        factory = async_sessionmaker(bind=eng, class_=AsyncSession, expire_on_commit=False)
        async with eng.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

        uid = str(uuid.uuid4())
        did = str(uuid.uuid4())
        async with factory() as db:
            db.add_all([User(id=uid, display_name="Tester"), Device(id=did, user_id=uid, name="Dev", platform="test")])
            await db.commit()

        # Register temporary test tools and clean up after
        tool_registry.register(_SlowTool())
        tool_registry.register(_BadOutputTool())
        try:
            # 1. Invalid arguments rejected before execute()
            async with factory() as db:
                t1 = AgentTask(
                    user_id=uid,
                    instruction="bad args",
                    status=TaskStatus.AWAITING_APPROVAL.value,
                )
                db.add(t1)
                await db.flush()
                s1 = TaskStep(
                    task_id=t1.id,
                    step_key="step_1",
                    description="bad args",
                    tool_id="filesystem.read_text",
                    arguments_json={"path": "a.txt", "extra_bad": True},
                    depends_on_json=[],
                    risk_level=RiskLevel.LOW.value,
                    status=StepStatus.PENDING.value,
                )
                db.add(s1)
                await db.commit()
                await _seed_valid_policy_events(db, t1)
                await execute_approved_task(t1, db, step_timeout_seconds=5.0)
                step_row = (await db.execute(select(TaskStep).where(TaskStep.id == s1.id))).scalar_one()
                assert step_row.error_code == "INVALID_TOOL_ARGUMENTS"

            # 2. Per-tool timeout (0.05s) triggers even when engine timeout is 5.0s
            async with factory() as db:
                t2 = AgentTask(
                    user_id=uid,
                    instruction="slow",
                    status=TaskStatus.AWAITING_APPROVAL.value,
                )
                db.add(t2)
                await db.flush()
                s2 = TaskStep(
                    task_id=t2.id,
                    step_key="step_1",
                    description="slow",
                    tool_id="test.slow_tool",
                    arguments_json={"delay": 0.3},
                    depends_on_json=[],
                    risk_level=RiskLevel.LOW.value,
                    status=StepStatus.PENDING.value,
                )
                db.add(s2)
                await db.commit()
                await _seed_valid_policy_events(db, t2)
                await execute_approved_task(t2, db, step_timeout_seconds=5.0)
                step_row = (await db.execute(select(TaskStep).where(TaskStep.id == s2.id))).scalar_one()
                assert step_row.error_code == "TOOL_TIMEOUT"

            # 3. Malformed tool output fails closed with INVALID_TOOL_OUTPUT
            async with factory() as db:
                t3 = AgentTask(
                    user_id=uid,
                    instruction="bad output",
                    status=TaskStatus.AWAITING_APPROVAL.value,
                )
                db.add(t3)
                await db.flush()
                s3 = TaskStep(
                    task_id=t3.id,
                    step_key="step_1",
                    description="bad output",
                    tool_id="test.bad_output_tool",
                    arguments_json={"delay": 0.0},
                    depends_on_json=[],
                    risk_level=RiskLevel.LOW.value,
                    status=StepStatus.PENDING.value,
                )
                db.add(s3)
                await db.commit()
                await _seed_valid_policy_events(db, t3)
                await execute_approved_task(t3, db, step_timeout_seconds=5.0)
                step_row = (await db.execute(select(TaskStep).where(TaskStep.id == s3.id))).scalar_one()
                assert step_row.error_code == "INVALID_TOOL_OUTPUT"
        finally:
            tool_registry._tools.pop("test.slow_tool", None)
            tool_registry._tools.pop("test.bad_output_tool", None)
            await eng.dispose()

    asyncio.run(_run())
