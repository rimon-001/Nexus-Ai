import asyncio
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.context.memory_retrieval import MemoryRetrievalService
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
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'memory_api.db'}"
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


def test_memory_crud_filtering_privacy_isolation_and_retrieval_boundary(tmp_path, monkeypatch):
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

        # Create normal preference and private vault entry
        m1 = client.post(
            "/api/v1/memory",
            json={
                "title": "Editor preference",
                "content": "Uses VS Code on MacBook Air",
                "category": "preference",
                "tags": ["dev"],
            },
        )
        assert m1.status_code == 201
        m1_id = m1.json()["memory_id"]
        assert m1.json()["sensitivity"] == "normal"

        m2 = client.post(
            "/api/v1/memory",
            json={
                "title": "Private journal",
                "content": "Personal private note about VS Code",
                "category": "explicit_note",
                "sensitivity": "private",
            },
        )
        assert m2.status_code == 201
        m2_id = m2.json()["memory_id"]

        # Owner can list both in management API and filter by category/sensitivity/q
        all_items = client.get("/api/v1/memory?limit=10&offset=0")
        assert all_items.status_code == 200
        assert len(all_items.json()) == 2

        prefs_only = client.get("/api/v1/memory?category=preference")
        assert [i["memory_id"] for i in prefs_only.json()] == [m1_id]

        priv_only = client.get("/api/v1/memory?sensitivity=private")
        assert [i["memory_id"] for i in priv_only.json()] == [m2_id]

        q_hits = client.get("/api/v1/memory?q=MacBook")
        assert [i["memory_id"] for i in q_hits.json()] == [m1_id]

        # Automatic retrieval must still exclude PRIVATE entry
        async def _retrieve_normal():
            async with factory() as db:
                return await MemoryRetrievalService(db).retrieve(
                    principal=AuthenticatedPrincipal(user_id=USER_A),
                    query="VS Code",
                    include_sensitive=True,
                )

        retrieved = asyncio.run(_retrieve_normal())
        assert [c.id for c in retrieved] == [m1_id]

        # Update entry
        updated = client.patch(
            f"/api/v1/memory/{m1_id}",
            json={"title": "IDE preference", "tags": ["dev", "macos"]},
        )
        assert updated.status_code == 200
        assert updated.json()["title"] == "IDE preference"
        assert updated.json()["tags"] == ["dev", "macos"]

        # Cross-user isolation: User B gets empty list and 404 on every endpoint
        active["principal"] = AuthenticatedPrincipal(user_id=USER_B, device_id=DEVICE_B)
        assert client.get("/api/v1/memory").json() == []
        assert client.get(f"/api/v1/memory/{m1_id}").status_code == 404
        assert client.patch(f"/api/v1/memory/{m1_id}", json={"title": "Hijack"}).status_code == 404
        assert client.delete(f"/api/v1/memory/{m1_id}").status_code == 404

        # Soft-delete removes entry from both management API and automatic retrieval
        active["principal"] = AuthenticatedPrincipal(user_id=USER_A, device_id=DEVICE_A)
        assert client.delete(f"/api/v1/memory/{m1_id}").status_code == 204
        assert client.get(f"/api/v1/memory/{m1_id}").status_code == 404
        assert asyncio.run(_retrieve_normal()) == []
    finally:
        app.dependency_overrides.clear()
        asyncio.run(eng.dispose())
