import asyncio
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.agent.planner import plan_validator
from app.core.config import settings
from app.db.base import Base
from app.db.models.identity import ensure_default_principal
from app.db.session import get_db
from app.execution.registry import tool_registry
from app.main import app
from app.schemas.plan import ExecutionPlan, PlanStep
from app.schemas.task import RiskLevel
from app.tools.base import ToolContext
from app.tools.filesystem.create_text import CreateTextTool


@pytest.fixture()
def authed_client(tmp_path, monkeypatch):
    test_key = "test-v01-core-key"
    monkeypatch.setattr(settings, "nexus_api_key", test_key)
    monkeypatch.setattr(settings, "app_env", "test")
    monkeypatch.setattr(settings, "allow_insecure_test_auth", False)

    db_url = f"sqlite+aiosqlite:///{tmp_path / 'test_v01.db'}"
    test_engine = create_async_engine(db_url, echo=False, future=True, poolclass=NullPool)
    test_session_local = async_sessionmaker(
        bind=test_engine, class_=AsyncSession, expire_on_commit=False
    )

    async def _init_db():
        async with test_engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with test_session_local() as session:
            await ensure_default_principal(session)
            await session.commit()

    asyncio.run(_init_db())

    async def _override_get_db():
        async with test_session_local() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    try:
        yield TestClient(app, headers={"X-NEXUS-KEY": test_key})
    finally:
        app.dependency_overrides.clear()
        asyncio.run(test_engine.dispose())


def test_health_and_tools(authed_client):
    health = authed_client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    tools = authed_client.get("/api/v1/tools")
    assert tools.status_code == 200
    tool_ids = {t["tool_id"] for t in tools.json()["tools"]}
    assert "filesystem.read_text" in tool_ids
    assert "filesystem.create_text" in tool_ids


def test_empty_and_oversized_instruction_rejected(authed_client):
    empty = authed_client.post("/api/v1/tasks", json={"instruction": ""})
    assert empty.status_code == 422

    oversized = authed_client.post("/api/v1/tasks", json={"instruction": "a" * 8001})
    assert oversized.status_code == 422


def test_invalid_state_transition_rejected(authed_client):
    created = authed_client.post("/api/v1/tasks", json={"instruction": "Test cancel flow"})
    assert created.status_code == 202
    task_id = created.json()["task_id"]

    first_cancel = authed_client.post(f"/api/v1/tasks/{task_id}/cancel")
    assert first_cancel.status_code == 200
    assert first_cancel.json()["status"] == "cancelled"

    second_cancel = authed_client.post(f"/api/v1/tasks/{task_id}/cancel")
    assert second_cancel.status_code == 409
    assert second_cancel.json()["detail"]["code"] == "INVALID_STATE_TRANSITION"


def test_unknown_tool_id_rejected():
    bad_plan = ExecutionPlan(
        objective="Run shell command",
        steps=[
            PlanStep(
                step_id="step_1",
                description="Attempt unauthorized shell tool",
                tool_id="system.shell_exec",
                arguments={"cmd": "rm -rf /"},
                expected_result="Should fail validation",
                risk_level=RiskLevel.RESTRICTED,
            )
        ],
    )
    with pytest.raises(HTTPException) as exc:
        plan_validator.validate(bad_plan, tool_registry)
    assert exc.value.status_code == 422
    assert exc.value.detail["code"] == "UNKNOWN_TOOL"


def test_missing_tool_argument_rejected():
    bad_plan = ExecutionPlan(
        objective="Create file without content",
        steps=[
            PlanStep(
                step_id="step_1",
                description="Missing content field",
                tool_id="filesystem.create_text",
                arguments={"path": "notes.txt"},
                expected_result="Should fail validation",
                risk_level=RiskLevel.MEDIUM,
            )
        ],
    )
    with pytest.raises(HTTPException) as exc:
        plan_validator.validate(bad_plan, tool_registry)
    assert exc.value.status_code == 422
    assert exc.value.detail["code"] == "INVALID_TOOL_ARGUMENTS"


def test_path_traversal_and_overwrite_blocked(tmp_path):
    tool = CreateTextTool()
    ctx = ToolContext(task_id="t1", step_id="s1", workspace_root=str(tmp_path))

    traversal = asyncio.run(tool.execute({"path": "../../private.txt", "content": "hack"}, ctx))
    assert traversal.success is False
    assert traversal.error_code == "PATH_OUTSIDE_SANDBOX"

    first_write = asyncio.run(tool.execute({"path": "safe.txt", "content": "hello"}, ctx))
    assert first_write.success is True
    assert asyncio.run(tool.verify({"path": "safe.txt", "content": "hello"}, first_write, ctx)) is True

    overwrite = asyncio.run(tool.execute({"path": "safe.txt", "content": "changed"}, ctx))
    assert overwrite.success is False
    assert overwrite.error_code == "FILE_ALREADY_EXISTS"
