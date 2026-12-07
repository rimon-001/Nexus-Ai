import asyncio
import json
from datetime import timedelta
import pytest
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.context.memory_retrieval import MemoryRetrievalService, MemoryService
from app.core.security import AuthenticatedPrincipal
from app.db.base import Base
from app.db.models.identity import User
from app.db.models.memory import (
    DEFAULT_TEMPORARY_MEMORY_TTL_DAYS,
    MemoryCategory,
    MemoryEntry,
    MemorySensitivity,
    utc_now,
)
from app.tools.base import ToolContext
from app.tools.memory.save_note import SaveNoteTool
from app.tools.memory.search_notes import SearchNotesTool

USER_A = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
USER_B = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"


async def _make_session_factory(tmp_path, name="mem.db"):
    db_url = f"sqlite+aiosqlite:///{tmp_path / name}"
    eng = create_async_engine(db_url, echo=False, poolclass=NullPool, connect_args={"timeout": 30})
    factory = async_sessionmaker(bind=eng, class_=AsyncSession, expire_on_commit=False)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with factory() as db:
        db.add_all([User(id=USER_A, display_name="User A"), User(id=USER_B, display_name="User B")])
        await db.commit()
    return eng, factory


@pytest.mark.anyio
async def test_user_isolation_and_privacy_and_expiry_filters(tmp_path):
    eng, factory = await _make_session_factory(tmp_path)
    p_a = AuthenticatedPrincipal(user_id=USER_A)
    p_b = AuthenticatedPrincipal(user_id=USER_B)
    try:
        async with factory() as db:
            svc = MemoryService(db)
            ret = MemoryRetrievalService(db)

            # User A normal preference (non-expiring)
            pref = await svc.create_entry(
                principal=p_a,
                title="FastAPI preference",
                content="Always use async SQLAlchemy with FastAPI.",
                tags=["python", "fastapi"],
                category=MemoryCategory.PREFERENCE,
            )
            assert pref.expires_at is None

            # User A temporary fact gets 30-day default TTL
            temp = await svc.create_entry(
                principal=p_a,
                title="FastAPI workshop",
                content="Workshop room 302 this week.",
                category=MemoryCategory.TEMPORARY_FACT,
            )
            assert temp.expires_at is not None
            delta_days = (temp.expires_at - temp.created_at).total_seconds() / 86400.0
            assert DEFAULT_TEMPORARY_MEMORY_TTL_DAYS - 0.1 <= delta_days <= DEFAULT_TEMPORARY_MEMORY_TTL_DAYS + 0.1

            # Expired memory
            await svc.create_entry(
                principal=p_a,
                title="Expired FastAPI token",
                content="Old FastAPI event from last month.",
                category=MemoryCategory.TEMPORARY_FACT,
                expires_at=utc_now() - timedelta(hours=1),
            )

            # Soft-deleted memory
            deleted = await svc.create_entry(
                principal=p_a,
                title="Deleted FastAPI draft",
                content="Should never be retrieved.",
            )
            assert await svc.soft_delete_entry(principal=p_a, entry_id=deleted.id) is True

            # Sensitive and private memories
            await svc.create_entry(
                principal=p_a,
                title="FastAPI mentor contact",
                content="Sensitive relationship note about FastAPI mentor.",
                category=MemoryCategory.PERSON_RELATIONSHIP,
            )
            await svc.create_entry(
                principal=p_a,
                title="Private FastAPI secret",
                content="Private vault note about FastAPI.",
                sensitivity=MemorySensitivity.PRIVATE,
            )

            # User B memory with same keyword
            await svc.create_entry(
                principal=p_b,
                title="User B FastAPI project",
                content="Belongs strictly to User B.",
            )

            # Default retrieval for User A: only normal active non-expired own memories
            res_a = await ret.retrieve(principal=p_a, query="FastAPI")
            titles_a = [c.title for c in res_a]
            assert titles_a == ["FastAPI preference", "FastAPI workshop"]
            assert all(c.trust_level == "untrusted_memory" for c in res_a)

            # include_sensitive=True includes sensitive, still excludes private/expired/deleted/User B
            res_a_sens = await ret.retrieve(principal=p_a, query="FastAPI", include_sensitive=True)
            titles_sens = {c.title for c in res_a_sens}
            assert "FastAPI mentor contact" in titles_sens
            assert "Private FastAPI secret" not in titles_sens
            assert "User B FastAPI project" not in titles_sens

            # User B sees only User B's memory
            res_b = await ret.retrieve(principal=p_b, query="FastAPI")
            assert [c.title for c in res_b] == ["User B FastAPI project"]

            # User B cannot delete User A's memory
            assert await svc.soft_delete_entry(principal=p_b, entry_id=pref.id) is False
    finally:
        await eng.dispose()


@pytest.mark.anyio
async def test_empty_query_never_dumps_and_budgets_are_enforced(tmp_path):
    eng, factory = await _make_session_factory(tmp_path)
    p_a = AuthenticatedPrincipal(user_id=USER_A)
    try:
        async with factory() as db:
            svc = MemoryService(db)
            ret = MemoryRetrievalService(db)

            for i in range(6):
                await svc.create_entry(
                    principal=p_a,
                    title=f"Architecture note {i}",
                    content=f"Detailed backend architecture note number {i}. " + ("x" * 200),
                    tags=["backend"],
                )

            assert await ret.retrieve(principal=p_a, query="") == []
            assert await ret.retrieve(principal=p_a, query="   ") == []
            assert await ret.retrieve(principal=p_a, query="unrelated_zebra_keyword") == []

            limited = await ret.retrieve(principal=p_a, query="architecture", limit=2, token_budget=5000)
            assert len(limited) == 2

            budgeted = await ret.retrieve(principal=p_a, query="architecture", limit=10, token_budget=120)
            assert 1 <= len(budgeted) < 6
            assert sum(c.estimated_tokens for c in budgeted) <= 120
    finally:
        await eng.dispose()


@pytest.mark.anyio
async def test_concurrent_writes_have_unique_ids_and_no_loss(tmp_path):
    eng, factory = await _make_session_factory(tmp_path, name="concurrent.db")
    p_a = AuthenticatedPrincipal(user_id=USER_A)
    try:
        async def _write(idx: int) -> str:
            async with factory() as db:
                entry = await MemoryService(db).create_entry(
                    principal=p_a,
                    title=f"Concurrent note {idx}",
                    content=f"Payload {idx}",
                    tags=["concurrent"],
                )
                return entry.id

        ids = await asyncio.gather(*(_write(i) for i in range(12)))
        assert len(set(ids)) == 12

        async with factory() as db:
            rows = (
                await db.execute(select(MemoryEntry).where(MemoryEntry.owner_user_id == USER_A))
            ).scalars().all()
            assert len(rows) == 12
    finally:
        await eng.dispose()


@pytest.mark.anyio
async def test_legacy_notes_json_import_is_idempotent_and_non_destructive(tmp_path):
    eng, factory = await _make_session_factory(tmp_path)
    notes_file = tmp_path / "notes.json"
    notes_file.write_text(
        json.dumps(
            [
                {
                    "id": 1,
                    "title": "Exam Schedule",
                    "content": "Software Engineering midterm on Sunday",
                    "tags": ["university"],
                    "saved_at": "2026-12-07T12:00:00+00:00",
                }
            ]
        ),
        encoding="utf-8",
    )
    try:
        async with factory() as db:
            svc = MemoryService(db)
            first_count = await svc.import_legacy_notes_json(notes_path=notes_file, owner_user_id=USER_A)
            second_count = await svc.import_legacy_notes_json(notes_path=notes_file, owner_user_id=USER_A)
            assert first_count == 1
            assert second_count == 0
            assert notes_file.exists()

            hits = await MemoryRetrievalService(db).retrieve(
                principal=AuthenticatedPrincipal(user_id=USER_A),
                query="midterm",
            )
            assert len(hits) == 1
            assert hits[0].source == "legacy_notes_json"
            assert hits[0].title == "Exam Schedule"
    finally:
        await eng.dispose()


@pytest.mark.anyio
async def test_memory_tools_and_service_fail_closed_without_user_id(tmp_path):
    eng, factory = await _make_session_factory(tmp_path)
    try:
        async with factory() as db:
            ctx = ToolContext(task_id="t1", step_id="s1", workspace_root=str(tmp_path), user_id=None, db=db)
            save_res = await SaveNoteTool().execute({"title": "A", "content": "B"}, ctx)
            assert save_res.success is False
            assert save_res.error_code == "UNAUTHORIZED_MEMORY_ACCESS"

            search_res = await SearchNotesTool().execute({"query": "A"}, ctx)
            assert search_res.success is False
            assert search_res.error_code == "UNAUTHORIZED_MEMORY_ACCESS"

            with pytest.raises(HTTPException) as exc:
                await MemoryRetrievalService(db).retrieve(
                    principal=AuthenticatedPrincipal(user_id=""),
                    query="A",
                )
            assert exc.value.status_code == 401
    finally:
        await eng.dispose()
