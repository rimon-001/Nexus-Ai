import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.db.base import Base
from app.db.models.identity import DEFAULT_LOCAL_USER_ID, ensure_default_principal
from app.execution.registry import tool_registry
from app.schemas.task import RiskLevel
from app.tools.base import ToolContext
from app.tools.device.phone_actions import CallTool, OpenUrlTool, SmsTool
from app.tools.filesystem.append_text import AppendTextTool
from app.tools.filesystem.list_dir import ListDirTool
from app.tools.memory.save_note import SaveNoteTool
from app.tools.memory.search_notes import SearchNotesTool


def _ctx(tmp_path, *, user_id: str | None = DEFAULT_LOCAL_USER_ID, db=None) -> ToolContext:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir(parents=True, exist_ok=True)
    return ToolContext(
        task_id="test-task",
        step_id="test-step",
        workspace_root=str(sandbox),
        user_id=user_id,
        db=db,
    )


@pytest.mark.anyio
async def test_list_dir_and_append_text(tmp_path):
    ctx = _ctx(tmp_path)
    demo = tmp_path / "sandbox" / "demo.txt"
    demo.write_text("Line 1", encoding="utf-8")

    list_tool = ListDirTool()
    list_res = await list_tool.execute({"path": "."}, ctx)
    assert list_res.success is True
    assert await list_tool.verify({"path": "."}, list_res, ctx) is True
    assert any(e["name"] == "demo.txt" for e in list_res.data["entries"])

    append_tool = AppendTextTool()
    append_args = {"path": "demo.txt", "content": "\nLine 2"}
    append_res = await append_tool.execute(append_args, ctx)
    assert append_res.success is True
    assert await append_tool.verify(append_args, append_res, ctx) is True
    assert demo.read_text(encoding="utf-8") == "Line 1\nLine 2"


@pytest.mark.anyio
async def test_memory_save_and_search(tmp_path):
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'tools_mem.db'}"
    eng = create_async_engine(db_url, echo=False, poolclass=NullPool)
    session_local = async_sessionmaker(bind=eng, class_=AsyncSession, expire_on_commit=False)

    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with session_local() as db:
        await ensure_default_principal(db)
        await db.commit()

        ctx = _ctx(tmp_path, user_id=DEFAULT_LOCAL_USER_ID, db=db)
        save_tool = SaveNoteTool()
        search_tool = SearchNotesTool()

        save_args = {"title": "Demo Day", "content": "Friday at 4 PM", "tags": ["nexus"]}
        save_res = await save_tool.execute(save_args, ctx)
        assert save_res.success is True
        assert await save_tool.verify(save_args, save_res, ctx) is True

        search_res = await search_tool.execute({"query": "Friday"}, ctx)
        assert search_res.success is True
        assert len(search_res.data["matches"]) == 1
        assert "Demo Day" in search_res.data["content"]

        # Empty query never dumps the memory store
        empty_res = await search_tool.execute({"query": ""}, ctx)
        assert empty_res.success is True
        assert empty_res.data["matches"] == []

    await eng.dispose()


@pytest.mark.anyio
async def test_device_phone_actions(tmp_path):
    ctx = _ctx(tmp_path)

    url_tool = OpenUrlTool()
    url_res = await url_tool.execute({"url": "https://github.com"}, ctx)
    assert url_res.success is True
    assert url_res.data["client_action"]["uri"] == "https://github.com"

    with pytest.raises(ValueError):
        url_tool.validate_arguments({"url": "ftp://invalid.com"})

    call_tool = CallTool()
    call_res = await call_tool.execute({"phone_number": "+880 1700000000"}, ctx)
    assert call_res.success is True
    assert call_res.data["client_action"]["uri"] == "tel:+8801700000000"
    assert call_res.data["client_action"]["delivery_status"] == "dialer_opened"
    assert call_res.data["client_action"]["requires_user_send"] is True

    sms_tool = SmsTool()
    sms_res = await sms_tool.execute({"phone_number": "01700000000", "message": "Hi NEXUS"}, ctx)
    assert sms_res.success is True
    assert sms_res.data["client_action"]["uri"].startswith("sms:01700000000?body=")
    assert sms_res.data["client_action"]["delivery_status"] == "composer_opened"
    assert sms_res.data["client_action"]["requires_user_send"] is True


def test_registry_risk_levels_for_policy_engine():
    for tid in ["filesystem.read_text", "filesystem.list_dir", "memory.search_notes", "web.search"]:
        tool = tool_registry.get(tid)
        assert tool is not None, f"Missing tool: {tid}"
        assert tool.risk_level == RiskLevel.LOW

    for tid in ["filesystem.create_text", "filesystem.append_text", "memory.save_note", "device.open_url"]:
        tool = tool_registry.get(tid)
        assert tool is not None, f"Missing tool: {tid}"
        assert tool.risk_level == RiskLevel.MEDIUM

    for tid in ["device.call", "device.sms"]:
        tool = tool_registry.get(tid)
        assert tool is not None, f"Missing tool: {tid}"
        assert tool.risk_level == RiskLevel.HIGH
