import uuid
from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, ForeignKey, JSON, String
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

DEFAULT_LOCAL_USER_ID = "00000000-0000-0000-0000-000000000001"
DEFAULT_LOCAL_DEVICE_ID = "00000000-0000-0000-0000-000000000002"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    display_name: Mapped[str] = mapped_column(String(120), nullable=False, default="Local Owner")
    email: Mapped[str | None] = mapped_column(String(255), nullable=True, unique=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    preferences_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False, default="Local Device")
    platform: Mapped[str] = mapped_column(String(32), nullable=False, default="android")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


async def ensure_default_principal(db: AsyncSession) -> tuple[User, Device]:
    user = await db.get(User, DEFAULT_LOCAL_USER_ID)
    if user is None:
        user = User(
            id=DEFAULT_LOCAL_USER_ID,
            display_name="Local Owner",
            is_active=True,
            preferences_json={},
        )
        db.add(user)
        await db.flush()

    device = await db.get(Device, DEFAULT_LOCAL_DEVICE_ID)
    if device is None:
        device = Device(
            id=DEFAULT_LOCAL_DEVICE_ID,
            user_id=user.id,
            name="Local Device",
            platform="android",
            is_active=True,
        )
        db.add(device)
        await db.flush()

    return user, device
