import asyncio
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.config import settings
from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.db.base import Base
from app.db.models.identity import Device, User
from app.db.models.task import AgentTask
from app.db.session import get_db
from app.main import app

USER_A = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
USER_B = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
DEVICE_A = "dddddddd-dddd-dddd-dddd-ddddddddddda"
DEVICE_B = "dddddddd-dddd-dddd-dddd-dddddddddddb"


@pytest.fixture()
def multi_user_env(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "nexus_api_key", "unused-overridden-key")
    monkeypatch.setattr(settings, "app_env", "test")
    monkeypatch.setattr(settings, "allow_insecure_test_auth", False)

    db_url = f"sqlite+aiosqlite:///{tmp_path / 'ownership.db'}"
    test_engine = create_async_engine(db_url, echo=False, future=True, poolclass=NullPool)
    session_local = async_sessionmaker(bind=test_engine, class_=AsyncSession, expire_on_commit=False)

    async def _init():
        async with test_engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with session_local() as db:
            db.add_all(
                [
                    User(id=USER_A, display_name="User A"),
                    User(id=USER_B, display_name="User B"),
                    Device(id=DEVICE_A, user_id=USER_A, name="Phone A", platform="android"),
                    Device(id=DEVICE_B, user_id=USER_B, name="Phone B", platform="android"),
                ]
            )
            await db.commit()

    asyncio.run(_init())

    active = {"principal": AuthenticatedPrincipal(user_id=USER_A, device_id=DEVICE_A)}

    async def _override_get_db():
        async with session_local() as session:
            yield session

    async def _override_principal():
        return active["principal"]

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_current_principal] = _override_principal
    try:
        yield {
            "client": TestClient(app),
            "set_user": lambda uid, did: active.update(
                {"principal": AuthenticatedPrincipal(user_id=uid, device_id=did)}
            ),
            "session_local": session_local,
        }
    finally:
        app.dependency_overrides.clear()
        asyncio.run(test_engine.dispose())


def test_cross_user_task_access_and_actions_are_denied(multi_user_env):
    client = multi_user_env["client"]
    set_user = multi_user_env["set_user"]

    # User A creates a task (attempting to spoof user_id=USER_B in body must be ignored)
    set_user(USER_A, DEVICE_A)
    created = client.post(
        "/api/v1/tasks",
        json={"instruction": "Private task for User A", "user_id": USER_B},
    )
    assert created.status_code == 202
    task_id = created.json()["task_id"]

    async def _check_owner():
        async with multi_user_env["session_local"]() as db:
            row = await db.get(AgentTask, task_id)
            return row.user_id, row.device_id

    owner_id, dev_id = asyncio.run(_check_owner())
    assert owner_id == USER_A
    assert dev_id == DEVICE_A

    # User A can list and read their task
    assert len(client.get("/api/v1/tasks").json()) == 1
    assert client.get(f"/api/v1/tasks/{task_id}").status_code == 200
    assert client.get(f"/api/v1/tasks/{task_id}/steps").status_code == 200
    assert client.get(f"/api/v1/tasks/{task_id}/events").status_code == 200

    # Switch to User B: list is empty and every endpoint targeting User A's task returns 404
    set_user(USER_B, DEVICE_B)
    assert client.get("/api/v1/tasks").json() == []
    assert client.get(f"/api/v1/tasks/{task_id}").status_code == 404
    assert client.get(f"/api/v1/tasks/{task_id}/steps").status_code == 404
    assert client.get(f"/api/v1/tasks/{task_id}/events").status_code == 404
    assert client.post(f"/api/v1/tasks/{task_id}/cancel").status_code == 404
    assert client.post(f"/api/v1/tasks/{task_id}/plan").status_code == 404
    assert client.post(f"/api/v1/tasks/{task_id}/clarify", json={"answer": "hi"}).status_code == 404
    assert client.post(f"/api/v1/tasks/{task_id}/approve").status_code == 404
    assert client.post(f"/api/v1/tasks/{task_id}/reject").status_code == 404

    # User A can still cancel their own task
    set_user(USER_A, DEVICE_A)
    cancelled = client.post(f"/api/v1/tasks/{task_id}/cancel")
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"
