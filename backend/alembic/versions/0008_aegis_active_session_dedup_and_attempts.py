"""Add audit_sessions.attempt_count and partial unique active-session dedup index.

Revision ID: 0008_aegis_active_session_dedup_and_attempts
Revises: 0007_aegis_persistence_and_history
Create Date: 2026-12-09
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0008_aegis_active_session_dedup_and_attempts"
down_revision: Union[str, Sequence[str], None] = "0007_aegis_persistence_and_history"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()

    # Preflight check: abort if duplicate active (project_id, dedup_key) rows exist
    dup_rows = bind.execute(
        sa.text(
            "SELECT project_id, dedup_key, COUNT(*) AS cnt "
            "FROM audit_sessions "
            "WHERE status IN ('queued', 'running') "
            "GROUP BY project_id, dedup_key "
            "HAVING COUNT(*) > 1 "
            "LIMIT 5"
        )
    ).fetchall()
    if dup_rows:
        sample = ", ".join(
            f"(project_id={r[0]}, dedup_key={r[1]}, count={r[2]})" for r in dup_rows
        )
        raise RuntimeError(
            "Migration 0008 aborted: duplicate active (project_id, dedup_key) rows exist in "
            f"audit_sessions (sample: {sample}). Resolve duplicates manually before creating "
            "uq_audit_sessions_active_dedup."
        )

    # 1. Add attempt_count with SQLite-safe batch backfill
    with op.batch_alter_table("audit_sessions") as batch_op:
        batch_op.add_column(sa.Column("attempt_count", sa.Integer(), nullable=True))

    bind.execute(
        sa.text(
            "UPDATE audit_sessions "
            "SET attempt_count = CASE WHEN status = 'queued' THEN 0 ELSE 1 END "
            "WHERE attempt_count IS NULL"
        )
    )

    with op.batch_alter_table("audit_sessions") as batch_op:
        batch_op.alter_column(
            "attempt_count",
            existing_type=sa.Integer(),
            nullable=False,
            server_default="0",
        )

    # 2. Create partial unique index AFTER batch_alter_table so SQLite preserves WHERE predicate
    op.create_index(
        "uq_audit_sessions_active_dedup",
        "audit_sessions",
        ["project_id", "dedup_key"],
        unique=True,
        sqlite_where=sa.text("status IN ('queued', 'running')"),
        postgresql_where=sa.text("status IN ('queued', 'running')"),
    )


def downgrade() -> None:
    op.drop_index("uq_audit_sessions_active_dedup", table_name="audit_sessions")

    with op.batch_alter_table("audit_sessions") as batch_op:
        batch_op.drop_column("attempt_count")
