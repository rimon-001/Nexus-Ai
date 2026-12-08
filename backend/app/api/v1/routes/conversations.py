from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.context.conversation_context import ConversationContextManager
from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.db.models.conversation import Conversation, ConversationMessage, MessageRole, utc_now
from app.db.session import get_db
from app.schemas.conversation import (
    ConversationCreate,
    ConversationMessageCreate,
    ConversationMessageResponse,
    ConversationResponse,
    ConversationUpdate,
)

router = APIRouter(prefix="/conversations", tags=["conversations"])

DEFAULT_CONVERSATION_TITLE = "New Conversation"


def _to_conversation_response(conv: Conversation, message_count: int = 0) -> ConversationResponse:
    return ConversationResponse(
        conversation_id=UUID(conv.id),
        title=conv.title or DEFAULT_CONVERSATION_TITLE,
        created_at=conv.created_at,
        updated_at=conv.updated_at,
        message_count=message_count,
    )


def _to_message_response(msg: ConversationMessage) -> ConversationMessageResponse:
    return ConversationMessageResponse(
        message_id=UUID(msg.id),
        conversation_id=UUID(msg.conversation_id),
        role=msg.role,
        content=msg.content,
        trust_level=msg.trust_level,
        created_at=msg.created_at,
    )


async def _require_owned_conversation(
    db: AsyncSession,
    conversation_id: UUID,
    principal: AuthenticatedPrincipal,
) -> Conversation:
    res = await db.execute(
        select(Conversation).where(
            Conversation.id == str(conversation_id),
            Conversation.owner_user_id == principal.user_id,
            Conversation.deleted_at.is_(None),
        )
    )
    conv = res.scalar_one_or_none()
    if conv is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "CONVERSATION_NOT_FOUND", "message": "Conversation not found."},
        )
    return conv


@router.get("", response_model=list[ConversationResponse])
async def list_conversations(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    stmt = (
        select(Conversation, func.count(ConversationMessage.id).label("msg_count"))
        .outerjoin(
            ConversationMessage,
            (ConversationMessage.conversation_id == Conversation.id)
            & (ConversationMessage.owner_user_id == principal.user_id),
        )
        .where(
            Conversation.owner_user_id == principal.user_id,
            Conversation.deleted_at.is_(None),
        )
        .group_by(Conversation.id)
        .order_by(Conversation.updated_at.desc(), Conversation.id.desc())
        .limit(limit)
        .offset(offset)
    )
    rows = (await db.execute(stmt)).all()
    return [_to_conversation_response(conv, int(count)) for conv, count in rows]


@router.post("", response_model=ConversationResponse, status_code=status.HTTP_201_CREATED)
async def create_conversation(
    payload: ConversationCreate,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    clean_title = (payload.title or "").strip() or DEFAULT_CONVERSATION_TITLE
    conv = Conversation(
        owner_user_id=principal.user_id,
        title=clean_title,
    )
    db.add(conv)
    await db.commit()
    await db.refresh(conv)
    return _to_conversation_response(conv, 0)


@router.get("/{conversation_id}", response_model=ConversationResponse)
async def get_conversation(
    conversation_id: UUID,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    conv = await _require_owned_conversation(db, conversation_id, principal)
    count = (
        await db.execute(
            select(func.count(ConversationMessage.id)).where(
                ConversationMessage.conversation_id == conv.id,
                ConversationMessage.owner_user_id == principal.user_id,
            )
        )
    ).scalar_one()
    return _to_conversation_response(conv, int(count))


@router.patch("/{conversation_id}", response_model=ConversationResponse)
async def update_conversation(
    conversation_id: UUID,
    payload: ConversationUpdate,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    conv = await _require_owned_conversation(db, conversation_id, principal)
    clean_title = payload.title.strip()
    if not clean_title:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={"code": "INVALID_TITLE", "message": "Conversation title cannot be empty."},
        )
    conv.title = clean_title
    conv.updated_at = utc_now()
    await db.commit()
    await db.refresh(conv)

    count = (
        await db.execute(
            select(func.count(ConversationMessage.id)).where(
                ConversationMessage.conversation_id == conv.id,
                ConversationMessage.owner_user_id == principal.user_id,
            )
        )
    ).scalar_one()
    return _to_conversation_response(conv, int(count))


@router.delete("/{conversation_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_conversation(
    conversation_id: UUID,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    conv = await _require_owned_conversation(db, conversation_id, principal)
    conv.deleted_at = utc_now()
    await db.commit()


@router.get("/{conversation_id}/messages", response_model=list[ConversationMessageResponse])
async def list_conversation_messages(
    conversation_id: UUID,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    conv = await _require_owned_conversation(db, conversation_id, principal)
    res = await db.execute(
        select(ConversationMessage)
        .where(
            ConversationMessage.conversation_id == conv.id,
            ConversationMessage.owner_user_id == principal.user_id,
        )
        .order_by(ConversationMessage.created_at.asc(), ConversationMessage.id.asc())
        .limit(limit)
        .offset(offset)
    )
    return [_to_message_response(m) for m in res.scalars().all()]


@router.post(
    "/{conversation_id}/messages",
    response_model=ConversationMessageResponse,
    status_code=status.HTTP_201_CREATED,
)
async def post_conversation_message(
    conversation_id: UUID,
    payload: ConversationMessageCreate,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    clean_content = payload.content.strip()
    if not clean_content:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={"code": "EMPTY_MESSAGE", "message": "Message content cannot be empty."},
        )

    msg = await ConversationContextManager(db).append_message(
        principal=principal,
        conversation_id=conversation_id,
        role=MessageRole.USER,
        content=clean_content,
        commit=True,
    )
    return _to_message_response(msg)
