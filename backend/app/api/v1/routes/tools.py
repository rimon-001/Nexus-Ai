from fastapi import APIRouter, Depends

from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.execution.registry import tool_registry

router = APIRouter(
    prefix="/tools",
    tags=["tools"],
    dependencies=[Depends(get_current_principal)],
)


@router.get("")
async def list_tools():
    return {"tools": tool_registry.metadata()}
