from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.context.memory_retrieval import MemoryService
from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.db.models.memory import MemoryCategory, MemoryEntry, MemorySensitivity
from app.db.session import get_db
from app.schemas.memory import MemoryCreate, MemoryResponse, MemoryUpdate

router = APIRouter(prefix="/memory", tags=["memory"])


def _to_memory_response(entry: MemoryEntry) -> MemoryResponse:
    return MemoryResponse(
        memory_id=UUID(entry.id),
        title=entry.title,
        content=entry.content,
        category=entry.category,
        sensitivity=entry.sensitivity,
        tags=list(entry.tags_json or []),
        source=entry.source,
        created_at=entry.created_at,
        updated_at=entry.updated_at,
        expires_at=entry.expires_at,
    )


@router.get("", response_model=list[MemoryResponse])
async def list_memories(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    category: MemoryCategory | None = Query(default=None),
    sensitivity: MemorySensitivity | None = Query(default=None),
    q: str | None = Query(default=None, max_length=200),
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    rows = await MemoryService(db).list_entries(
        principal=principal,
        limit=limit,
        offset=offset,
        category=category,
        sensitivity=sensitivity,
        query=q,
    )
    return [_to_memory_response(r) for r in rows]


@router.post("", response_model=MemoryResponse, status_code=status.HTTP_201_CREATED)
async def create_memory(
    payload: MemoryCreate,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    entry = await MemoryService(db).create_entry(
        principal=principal,
        title=payload.title,
        content=payload.content,
        tags=payload.tags,
        category=payload.category,
        sensitivity=payload.sensitivity,
        source="user_api",
        ttl_days=payload.ttl_days,
        commit=True,
    )
    return _to_memory_response(entry)


@router.get("/{memory_id}", response_model=MemoryResponse)
async def get_memory(
    memory_id: UUID,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    entry = await MemoryService(db).get_entry(principal=principal, entry_id=str(memory_id))
    if entry is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "MEMORY_NOT_FOUND", "message": "Memory entry not found."},
        )
    return _to_memory_response(entry)


@router.patch("/{memory_id}", response_model=MemoryResponse)
async def update_memory(
    memory_id: UUID,
    payload: MemoryUpdate,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    entry = await MemoryService(db).update_entry(
        principal=principal,
        entry_id=str(memory_id),
        title=payload.title,
        content=payload.content,
        category=payload.category,
        sensitivity=payload.sensitivity,
        tags=payload.tags,
        commit=True,
    )
    if entry is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "MEMORY_NOT_FOUND", "message": "Memory entry not found."},
        )
    return _to_memory_response(entry)


@router.delete("/{memory_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_memory(
    memory_id: UUID,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    deleted = await MemoryService(db).soft_delete_entry(
        principal=principal,
        entry_id=str(memory_id),
        commit=True,
    )
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "MEMORY_NOT_FOUND", "message": "Memory entry not found."},
        )
