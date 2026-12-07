"""Add user-scoped memory_entries table with category, sensitivity, and TTL support.

Revision ID: 0003_memory_entries
Revises: 0002_identity_and_ownership
Create Date: 2026-12-08
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0003_memory_entries"
down_revision: Union[str, Sequence[str], None] = "0002_identity_and_ownership"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "memory_entries",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("owner_user_id", sa.String(length=36), nullable=False),
        sa.Column("title", sa.String(length=160), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False, server_default="explicit_note"),
        sa.Column("sensitivity", sa.String(length=16), nullable=False, server_default="normal"),
        sa.Column("tags_json", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("source", sa.String(length=64), nullable=False, server_default="user_note"),
        sa.Column("legacy_key", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["owner_user_id"], ["users.id"], name="fk_memory_entries_owner_user_id"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_memory_entries_owner_user_id", "memory_entries", ["owner_user_id"], unique=False)
    op.create_index(
        "ix_memory_entries_owner_active",
        "memory_entries",
        ["owner_user_id", "deleted_at", "expires_at"],
        unique=False,
    )
    op.create_index(
        "ix_memory_entries_owner_category",
        "memory_entries",
        ["owner_user_id", "category"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_memory_entries_owner_category", table_name="memory_entries")
    op.drop_index("ix_memory_entries_owner_active", table_name="memory_entries")
    op.drop_index("ix_memory_entries_owner_user_id", table_name="memory_entries")
    op.drop_table("memory_entries")
