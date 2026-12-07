from fastapi import APIRouter, Depends

from app.core.security import verify_api_key
from app.execution.registry import tool_registry

router = APIRouter(
    prefix="/tools",
    tags=["tools"],
    dependencies=[Depends(verify_api_key)],
)


@router.get("")
async def list_tools():
    return {"tools": tool_registry.metadata()}
