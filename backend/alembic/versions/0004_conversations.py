"""Add conversations, conversation_messages, and nullable agent_tasks.conversation_id.

Revision ID: 0004_conversations
Revises: 0003_memory_entries
Create Date: 2026-12-08
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0004_conversations"
down_revision: Union[str, Sequence[str], None] = "0003_memory_entries"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "conversations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("owner_user_id", sa.String(length=36), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["owner_user_id"], ["users.id"], name="fk_conversations_owner_user_id"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_conversations_owner_user_id", "conversations", ["owner_user_id"], unique=False)
    op.create_index(
        "ix_conversations_owner_active",
        "conversations",
        ["owner_user_id", "deleted_at", "updated_at"],
        unique=False,
    )

    op.create_table(
        "conversation_messages",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("conversation_id", sa.String(length=36), nullable=False),
        sa.Column("owner_user_id", sa.String(length=36), nullable=False),
        sa.Column("role", sa.String(length=24), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("trust_level", sa.String(length=32), nullable=False, server_default="user_input"),
        sa.Column("metadata_json", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["conversation_id"], ["conversations.id"], name="fk_conv_messages_conversation_id"
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"], ["users.id"], name="fk_conv_messages_owner_user_id"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_conversation_messages_conversation_id",
        "conversation_messages",
        ["conversation_id"],
        unique=False,
    )
    op.create_index(
        "ix_conversation_messages_owner_user_id",
        "conversation_messages",
        ["owner_user_id"],
        unique=False,
    )
    op.create_index(
        "ix_conversation_messages_conv_created",
        "conversation_messages",
        ["conversation_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_conversation_messages_owner",
        "conversation_messages",
        ["owner_user_id", "conversation_id"],
        unique=False,
    )

    with op.batch_alter_table("agent_tasks", recreate="always") as batch_op:
        batch_op.add_column(sa.Column("conversation_id", sa.String(length=36), nullable=True))
        batch_op.create_foreign_key(
            "fk_agent_tasks_conversation_id",
            "conversations",
            ["conversation_id"],
            ["id"],
        )
        batch_op.create_index("ix_agent_tasks_conversation_id", ["conversation_id"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("agent_tasks", recreate="always") as batch_op:
        batch_op.drop_index("ix_agent_tasks_conversation_id")
        batch_op.drop_constraint("fk_agent_tasks_conversation_id", type_="foreignkey")
        batch_op.drop_column("conversation_id")

    op.drop_index("ix_conversation_messages_owner", table_name="conversation_messages")
    op.drop_index("ix_conversation_messages_conv_created", table_name="conversation_messages")
    op.drop_index("ix_conversation_messages_owner_user_id", table_name="conversation_messages")
    op.drop_index("ix_conversation_messages_conversation_id", table_name="conversation_messages")
    op.drop_table("conversation_messages")

    op.drop_index("ix_conversations_owner_active", table_name="conversations")
    op.drop_index("ix_conversations_owner_user_id", table_name="conversations")
    op.drop_table("conversations")
