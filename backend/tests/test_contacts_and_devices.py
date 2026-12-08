import asyncio
import json
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

import app.execution.engine as execution_engine
from app.agent.planner import build_planner_prompt, planner
from app.context.builder import BuiltContext
from app.context.contact_resolver import ContactAliasResolver
from app.core.config import settings
from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.db.base import Base
from app.db.models.identity import Device, User
from app.db.models.task import TaskStep
from app.db.session import get_db
from app.execution.registry import tool_registry
from app.main import app
from app.schemas.plan import ExecutionPlan, PlanStep
from app.schemas.task import RiskLevel

USER_A = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
USER_B = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
DEVICE_A = "dddddddd-dddd-dddd-dddd-ddddddddddda"
DEVICE_B = "dddddddd-dddd-dddd-dddd-dddddddddddb"


async def _setup_db(tmp_path, name="contacts.db"):
    db_url = f"sqlite+aiosqlite:///{tmp_path / name}"
    eng = create_async_engine(db_url, echo=False, poolclass=NullPool, connect_args={"timeout": 30})
    factory = async_sessionmaker(bind=eng, class_=AsyncSession, expire_on_commit=False)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with factory() as db:
        db.add_all(
            [
                User(id=USER_A, display_name="User A"),
                User(id=USER_B, display_name="User B"),
                Device(id=DEVICE_A, user_id=USER_A, name="Phone A", platform="android"),
                Device(id=DEVICE_B, user_id=USER_B, name="Phone B", platform="android"),
            ]
        )
        await db.commit()
    return eng, factory


@pytest.mark.anyio
async def test_contact_resolver_handles_resolved_ambiguous_not_found_unauthorized_and_isolation(tmp_path):
    eng, factory = await _setup_db(tmp_path)
    p_a = AuthenticatedPrincipal(user_id=USER_A)
    p_b = AuthenticatedPrincipal(user_id=USER_B)
    try:
        async with factory() as db:
            resolver = ContactAliasResolver(db)
            await resolver.create_alias(
                principal=p_a,
                alias="panda",
                display_name="Nowshin",
                phone_number="+8801711111111",
                relationship_label="partner",
            )
            await resolver.create_alias(
                principal=p_a,
                alias="rafi",
                display_name="Rafi Ahmed",
                phone_number="+8801722222222",
            )
            await resolver.create_alias(
                principal=p_a,
                alias="rafi",
                display_name="Rafi Khan",
                phone_number="+8801733333333",
            )
            await resolver.create_alias(
                principal=p_b,
                alias="boss",
                display_name="User B Boss",
                phone_number="+8801799999999",
            )

            # Exact single match
            resolved = await resolver.resolve(principal=p_a, query="Panda")
            assert resolved.status == "resolved"
            assert resolved.display_name == "Nowshin"
            assert resolved.phone_number == "+8801711111111"
            assert resolved.confidence == 1.0
            assert resolved.source == "contact_aliases"

            # Ambiguous match returns names only, never guesses a phone number
            ambiguous = await resolver.resolve(principal=p_a, query="Rafi")
            assert ambiguous.status == "ambiguous"
            assert ambiguous.phone_number is None
            assert set(ambiguous.candidate_names) == {"Rafi Ahmed", "Rafi Khan"}

            # Cross-user isolation: User A cannot resolve User B's contact
            cross_user = await resolver.resolve(principal=p_a, query="boss")
            assert cross_user.status == "not_found"
            assert cross_user.phone_number is None

            # Unauthorized principal
            unauth = await resolver.resolve(principal=AuthenticatedPrincipal(user_id=""), query="panda")
            assert unauth.status == "unauthorized"
            assert unauth.phone_number is None
    finally:
        await eng.dispose()


def test_contacts_api_crud_isolation_and_planner_never_receives_full_contact_list(tmp_path, monkeypatch):
    eng, factory = asyncio.run(_setup_db(tmp_path, name="contacts_api.db"))
    monkeypatch.setattr(settings, "nexus_api_key", "unused-override")
    monkeypatch.setattr(settings, "app_env", "test")

    async def _fake_reply(*, objective, language, status, step_outputs):
        return f"Task {status}."

    monkeypatch.setattr(execution_engine, "synthesize_reply", _fake_reply)

    captured_contexts: list[BuiltContext | None] = []
    planner_called = {"count": 0}

    async def _fake_plan(self, instruction, tools_metadata, *, built_context=None):
        planner_called["count"] += 1
        captured_contexts.append(built_context)
        assert built_context is not None
        assert len(built_context.resolved_entities) == 1
        phone = built_context.resolved_entities[0]["phone_number"]
        return ExecutionPlan(
            objective=f"Draft SMS to {phone}",
            steps=[
                PlanStep(
                    step_id="step_1",
                    description="Open SMS composer",
                    tool_id="device.sms",
                    arguments={"phone_number": phone, "message": "I am on my way"},
                    depends_on=[],
                    expected_result="Composer opened",
                    risk_level=RiskLevel.HIGH,
                )
            ],
        )

    monkeypatch.setattr(type(planner), "create_plan", _fake_plan)

    active = {"principal": AuthenticatedPrincipal(user_id=USER_A, device_id=DEVICE_A)}

    async def _override_db():
        async with factory() as session:
            yield session

    async def _override_principal():
        return active["principal"]

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_current_principal] = _override_principal
    try:
        client = TestClient(app)

        # Seed multiple contacts for User A
        c1 = client.post(
            "/api/v1/contacts",
            json={"alias": "Nowshin", "display_name": "Nowshin", "phone_number": "+8801711111111"},
        )
        assert c1.status_code == 201
        c1_id = c1.json()["contact_id"]

        for alias, name, phone in [
            ("Rafi", "Rafi Ahmed", "+8801722222222"),
            ("Rafi", "Rafi Khan", "+8801733333333"),
            ("Dad", "Father", "+8801744444444"),
            ("Mentor", "Dr Karim", "+8801755555555"),
        ]:
            assert (
                client.post(
                    "/api/v1/contacts",
                    json={"alias": alias, "display_name": name, "phone_number": phone},
                ).status_code
                == 201
            )

        # User B sees zero contacts and cannot delete User A's contact
        active["principal"] = AuthenticatedPrincipal(user_id=USER_B, device_id=DEVICE_B)
        assert client.get("/api/v1/contacts").json() == []
        assert client.delete(f"/api/v1/contacts/{c1_id}").status_code == 404

        # Switch back to User A
        active["principal"] = AuthenticatedPrincipal(user_id=USER_A, device_id=DEVICE_A)

        # 1. Ambiguous target ("Call Rafi") triggers deterministic clarification without calling LLM
        amb_task = client.post("/api/v1/tasks", json={"instruction": "Call Rafi"}).json()["task_id"]
        amb_plan = client.post(f"/api/v1/tasks/{amb_task}/plan")
        assert amb_plan.status_code == 200
        assert amb_plan.json()["status"] == "awaiting_clarification"
        assert "Rafi Ahmed" in amb_plan.json()["clarification_question"]
        assert "Rafi Khan" in amb_plan.json()["clarification_question"]
        assert "+8801722222222" not in amb_plan.json()["clarification_question"]
        assert planner_called["count"] == 0

        # 2. Unknown target ("Text UnknownPerson hello") triggers deterministic clarification without hallucinating
        unk_task = client.post("/api/v1/tasks", json={"instruction": "Text UnknownPerson hello"}).json()["task_id"]
        unk_plan = client.post(f"/api/v1/tasks/{unk_task}/plan")
        assert unk_plan.status_code == 200
        assert unk_plan.json()["status"] == "awaiting_clarification"
        assert "No saved contact found" in unk_plan.json()["clarification_question"]
        assert planner_called["count"] == 0

        # 3. Resolved target ("Text Nowshin I am on my way") passes ONLY Nowshin to planner (never other contacts)
        res_task = client.post(
            "/api/v1/tasks",
            json={"instruction": "Text Nowshin I am on my way"},
        ).json()["task_id"]
        res_plan = client.post(f"/api/v1/tasks/{res_task}/plan")
        assert res_plan.status_code == 200
        assert res_plan.json()["status"] == "awaiting_approval"
        assert planner_called["count"] == 1

        built = captured_contexts[0]
        prompt_text = build_planner_prompt("Text Nowshin I am on my way", tool_registry.metadata(), built)
        assert "+8801711111111" in prompt_text
        # Other contacts must never leak into the planner prompt
        assert "+8801744444444" not in prompt_text
        assert "+8801755555555" not in prompt_text
        assert "Dr Karim" not in prompt_text

        # Exact payload approval flow
        approval_hash = res_plan.json()["approval_hash"]
        approved = client.post(
            f"/api/v1/tasks/{res_task}/approve",
            json={"approval_hash": approval_hash},
        )
        assert approved.status_code == 200
        assert approved.json()["status"] == "completed"

        events = client.get(f"/api/v1/tasks/{res_task}/events").json()
        step_ev = [e for e in events if e["event_type"] == "step.executed"][0]
        client_action = step_ev["details"]["output"]["client_action"]
        assert client_action["recipient"] == "+8801711111111"
        assert client_action["delivery_status"] == "composer_opened"
        assert client_action["requires_user_send"] is True
    finally:
        app.dependency_overrides.clear()
        asyncio.run(eng.dispose())


def test_contacts_get_patch_search_and_alias_normalization_update(tmp_path, monkeypatch):
    eng, factory = asyncio.run(_setup_db(tmp_path, name="contacts_patch.db"))
    monkeypatch.setattr(settings, "app_env", "test")
    active = {"principal": AuthenticatedPrincipal(user_id=USER_A, device_id=DEVICE_A)}

    async def _override_db():
        async with factory() as session:
            yield session

    async def _override_principal():
        return active["principal"]

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_current_principal] = _override_principal
    try:
        client = TestClient(app)

        created = client.post(
            "/api/v1/contacts",
            json={
                "alias": "Advisor",
                "display_name": "Prof Hasan",
                "phone_number": "+8801712345678",
                "relationship_label": "faculty",
            },
        )
        assert created.status_code == 201
        cid = created.json()["contact_id"]

        # GET single + search ?q=
        fetched = client.get(f"/api/v1/contacts/{cid}")
        assert fetched.status_code == 200
        assert fetched.json()["display_name"] == "Prof Hasan"

        search_hit = client.get("/api/v1/contacts?q=hasan")
        assert [c["contact_id"] for c in search_hit.json()] == [cid]
        assert client.get("/api/v1/contacts?q=nonexistent").json() == []

        # PATCH alias + phone -> resolver must immediately resolve the new normalized alias
        patched = client.patch(
            f"/api/v1/contacts/{cid}",
            json={"alias": "Thesis Supervisor", "phone_number": "+880 1799998888", "notes": "Room 402"},
        )
        assert patched.status_code == 200
        assert patched.json()["alias"] == "Thesis Supervisor"
        assert patched.json()["phone_number"] == "+8801799998888"
        assert patched.json()["notes"] == "Room 402"

        async def _resolve_new():
            async with factory() as db:
                return await ContactAliasResolver(db).resolve(
                    principal=AuthenticatedPrincipal(user_id=USER_A),
                    query="thesis supervisor",
                )

        res = asyncio.run(_resolve_new())
        assert res.status == "resolved"
        assert res.phone_number == "+8801799998888"

        # Cross-user isolation on GET/PATCH
        active["principal"] = AuthenticatedPrincipal(user_id=USER_B, device_id=DEVICE_B)
        assert client.get(f"/api/v1/contacts/{cid}").status_code == 404
        assert client.patch(f"/api/v1/contacts/{cid}", json={"alias": "Hijack"}).status_code == 404
    finally:
        app.dependency_overrides.clear()
        asyncio.run(eng.dispose())
