"""Add user-owned contact_aliases table for authorized contact resolution.

Revision ID: 0005_contact_aliases
Revises: 0004_conversations
Create Date: 2026-12-08
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0005_contact_aliases"
down_revision: Union[str, Sequence[str], None] = "0004_conversations"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "contact_aliases",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("owner_user_id", sa.String(length=36), nullable=False),
        sa.Column("alias", sa.String(length=120), nullable=False),
        sa.Column("alias_normalized", sa.String(length=120), nullable=False),
        sa.Column("display_name", sa.String(length=160), nullable=False),
        sa.Column("phone_number", sa.String(length=32), nullable=False),
        sa.Column("relationship_label", sa.String(length=64), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["owner_user_id"], ["users.id"], name="fk_contact_aliases_owner_user_id"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_contact_aliases_owner_user_id", "contact_aliases", ["owner_user_id"], unique=False)
    op.create_index(
        "ix_contact_aliases_owner_norm",
        "contact_aliases",
        ["owner_user_id", "alias_normalized", "deleted_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_contact_aliases_owner_norm", table_name="contact_aliases")
    op.drop_index("ix_contact_aliases_owner_user_id", table_name="contact_aliases")
    op.drop_table("contact_aliases")
