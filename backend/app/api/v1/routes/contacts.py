from datetime import datetime
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.context.contact_resolver import ContactAliasResolver
from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.db.models.contact import ContactAlias
from app.db.session import get_db

router = APIRouter(prefix="/contacts", tags=["contacts"])


class ContactAliasCreate(BaseModel):
    alias: str = Field(min_length=1, max_length=120)
    display_name: str = Field(min_length=1, max_length=160)
    phone_number: str = Field(min_length=3, max_length=32)
    relationship_label: str | None = Field(default=None, max_length=64)
    notes: str | None = Field(default=None, max_length=500)


class ContactAliasUpdate(BaseModel):
    alias: str | None = Field(default=None, min_length=1, max_length=120)
    display_name: str | None = Field(default=None, min_length=1, max_length=160)
    phone_number: str | None = Field(default=None, min_length=3, max_length=32)
    relationship_label: str | None = Field(default=None, max_length=64)
    notes: str | None = Field(default=None, max_length=500)


class ContactAliasResponse(BaseModel):
    contact_id: UUID
    alias: str
    display_name: str
    phone_number: str
    relationship_label: str | None = None
    notes: str | None = None
    created_at: datetime


def _to_contact_response(row: ContactAlias) -> ContactAliasResponse:
    return ContactAliasResponse(
        contact_id=UUID(row.id),
        alias=row.alias,
        display_name=row.display_name,
        phone_number=row.phone_number,
        relationship_label=row.relationship_label,
        notes=row.notes,
        created_at=row.created_at,
    )


@router.post("", response_model=ContactAliasResponse, status_code=status.HTTP_201_CREATED)
async def create_contact_alias(
    payload: ContactAliasCreate,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    row = await ContactAliasResolver(db).create_alias(
        principal=principal,
        alias=payload.alias,
        display_name=payload.display_name,
        phone_number=payload.phone_number,
        relationship_label=payload.relationship_label,
        notes=payload.notes,
        commit=True,
    )
    return _to_contact_response(row)


@router.get("", response_model=list[ContactAliasResponse])
async def list_contact_aliases(
    q: str | None = Query(default=None, max_length=120),
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    rows = await ContactAliasResolver(db).list_aliases(principal=principal, query=q)
    return [_to_contact_response(r) for r in rows]


@router.get("/{contact_id}", response_model=ContactAliasResponse)
async def get_contact_alias(
    contact_id: UUID,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    row = await ContactAliasResolver(db).get_alias(
        principal=principal,
        contact_id=str(contact_id),
    )
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "CONTACT_NOT_FOUND", "message": "Contact alias not found."},
        )
    return _to_contact_response(row)


@router.patch("/{contact_id}", response_model=ContactAliasResponse)
async def update_contact_alias(
    contact_id: UUID,
    payload: ContactAliasUpdate,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    row = await ContactAliasResolver(db).update_alias(
        principal=principal,
        contact_id=str(contact_id),
        alias=payload.alias,
        display_name=payload.display_name,
        phone_number=payload.phone_number,
        relationship_label=payload.relationship_label,
        notes=payload.notes,
        commit=True,
    )
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "CONTACT_NOT_FOUND", "message": "Contact alias not found."},
        )
    return _to_contact_response(row)


@router.delete("/{contact_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_contact_alias(
    contact_id: UUID,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    deleted = await ContactAliasResolver(db).delete_alias(
        principal=principal,
        contact_id=str(contact_id),
        commit=True,
    )
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "CONTACT_NOT_FOUND", "message": "Contact alias not found."},
        )
