from fastapi import APIRouter
from app.execution.registry import tool_registry

router = APIRouter(prefix="/tools", tags=["tools"])


@router.get("")
async def list_tools():
    return {"tools": tool_registry.metadata()}
