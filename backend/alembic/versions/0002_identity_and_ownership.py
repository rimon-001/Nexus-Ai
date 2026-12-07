"""Add users, devices, and backfill agent_tasks ownership foreign keys.

Revision ID: 0002_identity_and_ownership
Revises: 0001_baseline_v02
Create Date: 2026-12-08
"""
from datetime import datetime, timezone
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0002_identity_and_ownership"
down_revision: Union[str, Sequence[str], None] = "0001_baseline_v02"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

DEFAULT_LOCAL_USER_ID = "00000000-0000-0000-0000-000000000001"
DEFAULT_LOCAL_DEVICE_ID = "00000000-0000-0000-0000-000000000002"


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("display_name", sa.String(length=120), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("preferences_json", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("email", name="uq_users_email"),
    )
    op.create_table(
        "devices",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("platform", sa.String(length=32), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name="fk_devices_user_id"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_devices_user_id", "devices", ["user_id"], unique=False)

    now = datetime.now(timezone.utc)
    conn = op.get_bind()

    existing_user = conn.execute(
        sa.text("SELECT id FROM users WHERE id = :uid"),
        {"uid": DEFAULT_LOCAL_USER_ID},
    ).fetchone()
    if existing_user is None:
        conn.execute(
            sa.text(
                "INSERT INTO users (id, display_name, email, is_active, preferences_json, created_at, updated_at) "
                "VALUES (:id, :name, NULL, :active, :prefs, :created, :updated)"
            ),
            {
                "id": DEFAULT_LOCAL_USER_ID,
                "name": "Local Owner",
                "active": True,
                "prefs": "{}",
                "created": now,
                "updated": now,
            },
        )

    existing_device = conn.execute(
        sa.text("SELECT id FROM devices WHERE id = :did"),
        {"did": DEFAULT_LOCAL_DEVICE_ID},
    ).fetchone()
    if existing_device is None:
        conn.execute(
            sa.text(
                "INSERT INTO devices (id, user_id, name, platform, is_active, created_at, last_seen_at) "
                "VALUES (:id, :uid, :name, :platform, :active, :created, NULL)"
            ),
            {
                "id": DEFAULT_LOCAL_DEVICE_ID,
                "uid": DEFAULT_LOCAL_USER_ID,
                "name": "Local Device",
                "platform": "android",
                "active": True,
                "created": now,
            },
        )

    conn.execute(
        sa.text("UPDATE agent_tasks SET user_id = :uid WHERE user_id IS NULL OR user_id = ''"),
        {"uid": DEFAULT_LOCAL_USER_ID},
    )
    conn.execute(
        sa.text("UPDATE agent_tasks SET device_id = :did WHERE device_id IS NULL OR device_id = ''"),
        {"did": DEFAULT_LOCAL_DEVICE_ID},
    )

    with op.batch_alter_table("agent_tasks", recreate="always") as batch_op:
        batch_op.alter_column("user_id", existing_type=sa.String(length=36), nullable=False)
        batch_op.create_foreign_key("fk_agent_tasks_user_id", "users", ["user_id"], ["id"])
        batch_op.create_foreign_key("fk_agent_tasks_device_id", "devices", ["device_id"], ["id"])
        batch_op.create_index("ix_agent_tasks_user_id", ["user_id"], unique=False)
        batch_op.create_index("ix_agent_tasks_device_id", ["device_id"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("agent_tasks", recreate="always") as batch_op:
        batch_op.drop_index("ix_agent_tasks_device_id")
        batch_op.drop_index("ix_agent_tasks_user_id")
        batch_op.drop_constraint("fk_agent_tasks_device_id", type_="foreignkey")
        batch_op.drop_constraint("fk_agent_tasks_user_id", type_="foreignkey")
        batch_op.alter_column("user_id", existing_type=sa.String(length=36), nullable=True)

    op.drop_index("ix_devices_user_id", table_name="devices")
    op.drop_table("devices")
    op.drop_table("users")
