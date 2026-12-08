import asyncio
import uuid
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.agent.planner import planner
from app.agent.responder import (
    _direct_fallback_reply,
    format_clarification_message,
    synthesize_reply,
)
from app.assistant.clarification import MAX_CLARIFICATION_ROUNDS, is_cancel_phrase
from app.core.config import settings
from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.db.base import Base
from app.db.models.identity import Device, User
from app.db.models.task import AgentTask, TaskEvent
from app.db.session import get_db
from app.main import app
from app.schemas.plan import ExecutionPlan, PlanStep
from app.schemas.task import RiskLevel


def _setup_test_db(tmp_path):
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'clarification_v054.db'}"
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
    return eng, factory, AuthenticatedPrincipal(user_id=u1, device_id=d1)


def test_clarification_preserves_original_intent_and_resumes_via_assistant_turn(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "app_env", "test")
    eng, factory, p1 = _setup_test_db(tmp_path)
    seen_instructions: list[str] = []

    async def _fake_plan(instruction, tools_metadata, built_context=None):
        seen_instructions.append(instruction)
        if "+8801711223344" not in instruction:
            return ExecutionPlan(
                objective="Send SMS",
                plan_version=1,
                requires_clarification=True,
                clarification_question="What phone number should I send the SMS to?",
                steps=[],
            )
        return ExecutionPlan(
            objective="Send SMS to +8801711223344",
            plan_version=1,
            requires_clarification=False,
            steps=[
                PlanStep(
                    step_id="step_1",
                    description="Open SMS composer",
                    tool_id="device.sms",
                    arguments={"phone_number": "+8801711223344", "message": "I am 10 mins late"},
                    depends_on=[],
                    expected_result="SMS composer opened",
                    risk_level=RiskLevel.HIGH,
                )
            ],
        )

    monkeypatch.setattr(planner, "create_plan", _fake_plan)

    async def _override_db():
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_current_principal] = lambda: p1
    try:
        client = TestClient(app)
        conv_id = client.post("/api/v1/conversations", json={"title": "SMS Flow"}).json()["conversation_id"]

        r1 = client.post(
            "/api/v1/assistant/turn",
            json={"message": "Send an sms saying I am 10 mins late", "conversation_id": conv_id},
        )
        assert r1.status_code == 200
        b1 = r1.json()
        assert b1["mode"] == "clarification"
        assert b1["task"]["status"] == "awaiting_clarification"
        task_id = b1["task"]["task_id"]

        r2 = client.post(
            "/api/v1/assistant/turn",
            json={"message": "+8801711223344", "conversation_id": conv_id},
        )
        assert r2.status_code == 200
        b2 = r2.json()
        assert b2["mode"] == "task"
        assert b2["task"]["task_id"] == task_id
        assert b2["task"]["status"] == "awaiting_approval"
        assert b2["task"]["approval_hash"]

        assert len(seen_instructions) == 2
        assert "I am 10 mins late" in seen_instructions[1]
        assert "+8801711223344" in seen_instructions[1]

        async def _count_tasks():
            async with factory() as db:
                return len((await db.execute(select(AgentTask))).scalars().all())

        assert asyncio.run(_count_tasks()) == 1
    finally:
        app.dependency_overrides.clear()
        asyncio.run(eng.dispose())


def test_clarification_loop_protection_stops_after_max_rounds(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "app_env", "test")
    eng, factory, p1 = _setup_test_db(tmp_path)

    async def _always_clarify(instruction, tools_metadata, built_context=None):
        return ExecutionPlan(
            objective="Unclear file task",
            plan_version=1,
            requires_clarification=True,
            clarification_question="Which exact file path should I use?",
            steps=[],
        )

    monkeypatch.setattr(planner, "create_plan", _always_clarify)

    async def _override_db():
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_current_principal] = lambda: p1
    try:
        client = TestClient(app)
        t_res = client.post("/api/v1/tasks", json={"instruction": "Create a file"})
        assert t_res.status_code == 202
        task_id = t_res.json()["task_id"]
        p_res = client.post(f"/api/v1/tasks/{task_id}/plan")
        assert p_res.status_code == 200
        assert p_res.json()["status"] == "awaiting_clarification"

        for round_num in range(1, MAX_CLARIFICATION_ROUNDS):
            c_res = client.post(f"/api/v1/tasks/{task_id}/clarify", json={"answer": f"maybe file {round_num}"})
            assert c_res.status_code == 200
            assert c_res.json()["status"] == "awaiting_clarification"

        final_res = client.post(f"/api/v1/tasks/{task_id}/clarify", json={"answer": "still not sure"})
        assert final_res.status_code == 200
        assert final_res.json()["status"] == "failed"
        assert str(MAX_CLARIFICATION_ROUNDS) in (final_res.json()["clarification_question"] or "")

        async def _has_limit_event():
            async with factory() as db:
                evs = (
                    await db.execute(
                        select(TaskEvent).where(
                            TaskEvent.task_id == task_id,
                            TaskEvent.event_type == "task.clarification_limit_exceeded",
                        )
                    )
                ).scalars().all()
                return len(evs)

        assert asyncio.run(_has_limit_event()) == 1
    finally:
        app.dependency_overrides.clear()
        asyncio.run(eng.dispose())


def test_cancel_phrase_during_clarification_cancels_task_bilingually(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "app_env", "test")
    eng, factory, p1 = _setup_test_db(tmp_path)

    async def _ask_clarify(instruction, tools_metadata, built_context=None):
        return ExecutionPlan(
            objective="Clarify note",
            plan_version=1,
            requires_clarification=True,
            clarification_question="কী নোট সেভ করবো?",
            steps=[],
        )

    monkeypatch.setattr(planner, "create_plan", _ask_clarify)

    async def _override_db():
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_current_principal] = lambda: p1
    try:
        client = TestClient(app)
        t_res = client.post(
            "/api/v1/tasks",
            json={"instruction": "নোট সেভ করো", "language": "bn_BD"},
        )
        assert t_res.status_code == 202
        task_id = t_res.json()["task_id"]
        p_res = client.post(f"/api/v1/tasks/{task_id}/plan")
        assert p_res.status_code == 200
        assert p_res.json()["status"] == "awaiting_clarification"

        c_res = client.post(f"/api/v1/tasks/{task_id}/clarify", json={"answer": "বাদ দাও"})
        assert c_res.status_code == 200
        body = c_res.json()
        assert body["status"] == "cancelled"
        assert "বাতিল" in (body["clarification_question"] or "")
        assert is_cancel_phrase("cancel")
        assert is_cancel_phrase("baad dao")
    finally:
        app.dependency_overrides.clear()
        asyncio.run(eng.dispose())


def test_bilingual_responder_templates_and_fallbacks(monkeypatch):
    monkeypatch.setattr(settings, "gemini_api_key", "")

    assert "Multiple contacts match" in format_clarification_message(
        "contact_ambiguous", "en_US", query="Rafi", options="Rafi A, Rafi B"
    )
    assert "একাধিক কন্টাক্ট" in format_clarification_message(
        "contact_ambiguous", "bn_BD", query="রাফি", options="রাফি ১, রাফি ২"
    )
    assert "multiple contacts" in format_clarification_message(
        "contact_ambiguous", "mixed_banglish", query="Rafi", options="Rafi A, Rafi B"
    ).lower()

    assert "হ্যালো" in _direct_fallback_reply("হ্যালো", "bn")
    assert "NEXUS AI" in _direct_fallback_reply("Salam kemon acho", "mixed_banglish")

    bn_reply = asyncio.run(synthesize_reply("Test", "bn_BD", "completed", []))
    assert "টাস্কের অবস্থা" in bn_reply
    en_reply = asyncio.run(synthesize_reply("Test", "en_US", "completed", []))
    assert "Task completed." == en_reply
