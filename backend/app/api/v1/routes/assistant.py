from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.assistant.orchestrator import assistant_orchestrator
from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.db.session import get_db
from app.schemas.assistant import AssistantTurnRequest, AssistantTurnResponse

router = APIRouter(prefix="/assistant", tags=["assistant"])


@router.post("/turn", response_model=AssistantTurnResponse)
async def assistant_turn(
    payload: AssistantTurnRequest,
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    db: AsyncSession = Depends(get_db),
):
    return await assistant_orchestrator.handle_turn(payload, db, principal)
