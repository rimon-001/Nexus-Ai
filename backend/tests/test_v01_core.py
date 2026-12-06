import asyncio
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.agent.planner import plan_validator
from app.execution.registry import tool_registry
from app.main import app
from app.schemas.plan import ExecutionPlan, PlanStep
from app.schemas.task import RiskLevel
from app.tools.base import ToolContext
from app.tools.filesystem.create_text import CreateTextTool

client = TestClient(app)


def test_health_and_tools():
    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    tools = client.get("/api/v1/tools")
    assert tools.status_code == 200
    tool_ids = {t["tool_id"] for t in tools.json()["tools"]}
    assert "filesystem.read_text" in tool_ids
    assert "filesystem.create_text" in tool_ids


def test_empty_and_oversized_instruction_rejected():
    empty = client.post("/api/v1/tasks", json={"instruction": ""})
    assert empty.status_code == 422

    oversized = client.post("/api/v1/tasks", json={"instruction": "a" * 8001})
    assert oversized.status_code == 422


def test_invalid_state_transition_rejected():
    created = client.post("/api/v1/tasks", json={"instruction": "Test cancel flow"})
    assert created.status_code == 202
    task_id = created.json()["task_id"]

    first_cancel = client.post(f"/api/v1/tasks/{task_id}/cancel")
    assert first_cancel.status_code == 200
    assert first_cancel.json()["status"] == "cancelled"

    second_cancel = client.post(f"/api/v1/tasks/{task_id}/cancel")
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
