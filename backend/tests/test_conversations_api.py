import asyncio
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.config import settings
from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.db.base import Base
from app.db.models.identity import Device, User
from app.db.session import get_db
from app.main import app

USER_A = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
USER_B = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
DEVICE_A = "dddddddd-dddd-dddd-dddd-ddddddddddda"
DEVICE_B = "dddddddd-dddd-dddd-dddd-dddddddddddb"


async def _setup_db(tmp_path):
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'conversations_api.db'}"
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


def test_conversations_crud_pagination_messages_and_cross_user_isolation(tmp_path, monkeypatch):
    eng, factory = asyncio.run(_setup_db(tmp_path))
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

        # Create with default title and custom title
        c1 = client.post("/api/v1/conversations", json={})
        assert c1.status_code == 201
        assert c1.json()["title"] == "New Conversation"
        c1_id = c1.json()["conversation_id"]

        c2 = client.post("/api/v1/conversations", json={"title": "Project Planning"})
        assert c2.status_code == 201
        c2_id = c2.json()["conversation_id"]

        # Pagination
        page1 = client.get("/api/v1/conversations?limit=1&offset=0")
        assert page1.status_code == 200
        assert len(page1.json()) == 1
        page2 = client.get("/api/v1/conversations?limit=1&offset=1")
        assert page2.status_code == 200
        assert len(page2.json()) == 1
        assert page1.json()[0]["conversation_id"] != page2.json()[0]["conversation_id"]

        # Rename
        renamed = client.patch(f"/api/v1/conversations/{c1_id}", json={"title": "Daily Standup"})
        assert renamed.status_code == 200
        assert renamed.json()["title"] == "Daily Standup"

        # Append messages & verify chronological order + pagination
        m1 = client.post(f"/api/v1/conversations/{c1_id}/messages", json={"content": "First turn"})
        m2 = client.post(f"/api/v1/conversations/{c1_id}/messages", json={"content": "Second turn"})
        assert m1.status_code == 201
        assert m2.status_code == 201
        assert m1.json()["role"] == "user"
        assert m1.json()["trust_level"] == "user_input"

        msgs = client.get(f"/api/v1/conversations/{c1_id}/messages?limit=10&offset=0")
        assert msgs.status_code == 200
        assert [m["content"] for m in msgs.json()] == ["First turn", "Second turn"]

        # Message count reflected on GET conversation
        detail = client.get(f"/api/v1/conversations/{c1_id}")
        assert detail.status_code == 200
        assert detail.json()["message_count"] == 2

        # Validation: oversized message rejected
        too_big = client.post(f"/api/v1/conversations/{c1_id}/messages", json={"content": "x" * 4001})
        assert too_big.status_code == 422

        # Cross-user isolation: User B gets empty list and 404 on every endpoint
        active["principal"] = AuthenticatedPrincipal(user_id=USER_B, device_id=DEVICE_B)
        assert client.get("/api/v1/conversations").json() == []
        assert client.get(f"/api/v1/conversations/{c1_id}").status_code == 404
        assert client.patch(f"/api/v1/conversations/{c1_id}", json={"title": "Hijack"}).status_code == 404
        assert client.delete(f"/api/v1/conversations/{c1_id}").status_code == 404
        assert client.get(f"/api/v1/conversations/{c1_id}/messages").status_code == 404
        assert client.post(f"/api/v1/conversations/{c1_id}/messages", json={"content": "Hi"}).status_code == 404

        # Soft-delete by User A removes conversation from active list and blocks further access
        active["principal"] = AuthenticatedPrincipal(user_id=USER_A, device_id=DEVICE_A)
        deleted = client.delete(f"/api/v1/conversations/{c2_id}")
        assert deleted.status_code == 204
        assert client.get(f"/api/v1/conversations/{c2_id}").status_code == 404
        remaining_ids = [c["conversation_id"] for c in client.get("/api/v1/conversations").json()]
        assert c2_id not in remaining_ids
        assert c1_id in remaining_ids
    finally:
        app.dependency_overrides.clear()
        asyncio.run(eng.dispose())
