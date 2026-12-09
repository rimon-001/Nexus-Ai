"""Add Aegis audit diagnostics, finding status history, session snapshot/config fields, and unique finding fingerprint.

Revision ID: 0007_aegis_persistence_and_history
Revises: 0006_aegis_core
Create Date: 2026-12-09
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0007_aegis_persistence_and_history"
down_revision: Union[str, Sequence[str], None] = "0006_aegis_core"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()

    # Preflight check: abort if duplicate (session_id, fingerprint) pairs exist in audit_findings
    dup_rows = bind.execute(
        sa.text(
            "SELECT session_id, fingerprint, COUNT(*) AS cnt "
            "FROM audit_findings "
            "GROUP BY session_id, fingerprint "
            "HAVING COUNT(*) > 1 "
            "LIMIT 5"
        )
    ).fetchall()
    if dup_rows:
        sample = ", ".join(f"(session_id={r[0]}, fingerprint={r[1]}, count={r[2]})" for r in dup_rows)
        raise RuntimeError(
            "Migration 0007 aborted: duplicate (session_id, fingerprint) rows exist in audit_findings "
            f"(sample: {sample}). Resolve duplicates manually before creating the unique index."
        )

    # 1. Add snapshot_id, audit_config_json, and updated_at to audit_sessions with safe backfill
    with op.batch_alter_table("audit_sessions") as batch_op:
        batch_op.add_column(sa.Column("snapshot_id", sa.String(length=128), nullable=True))
        batch_op.add_column(sa.Column("audit_config_json", sa.JSON(), nullable=True))
        batch_op.add_column(sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True))

    bind.execute(
        sa.text(
            "UPDATE audit_sessions "
            "SET audit_config_json = '{}' "
            "WHERE audit_config_json IS NULL"
        )
    )
    bind.execute(
        sa.text(
            "UPDATE audit_sessions "
            "SET updated_at = created_at "
            "WHERE updated_at IS NULL"
        )
    )

    with op.batch_alter_table("audit_sessions") as batch_op:
        batch_op.alter_column("audit_config_json", existing_type=sa.JSON(), nullable=False)
        batch_op.alter_column("updated_at", existing_type=sa.DateTime(timezone=True), nullable=False)

    op.create_index("ix_audit_sessions_project_created", "audit_sessions", ["project_id", "created_at"])

    # 2. Enforce unique (session_id, fingerprint) on audit_findings
    op.create_index(
        "uq_audit_findings_session_fingerprint",
        "audit_findings",
        ["session_id", "fingerprint"],
        unique=True,
    )

    # 3. Create audit_diagnostics table
    op.create_table(
        "audit_diagnostics",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("session_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("agent_id", sa.String(length=64), nullable=False),
        sa.Column("diagnostic_severity", sa.String(length=16), nullable=False),
        sa.Column("diagnostic_code", sa.String(length=64), nullable=False),
        sa.Column("safe_message", sa.String(length=500), nullable=False),
        sa.Column("source_path", sa.String(length=1024), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["session_id"], ["audit_sessions.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["engineering_projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_diagnostics_session_id", "audit_diagnostics", ["session_id"])
    op.create_index("ix_audit_diagnostics_project_id", "audit_diagnostics", ["project_id"])
    op.create_index("ix_audit_diagnostics_user_id", "audit_diagnostics", ["user_id"])

    # 4. Create append-only audit_finding_status_events table
    op.create_table(
        "audit_finding_status_events",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("previous_status", sa.String(length=32), nullable=False),
        sa.Column("new_status", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.String(length=500), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["finding_id"], ["audit_findings.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["engineering_projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_finding_status_events_finding_id", "audit_finding_status_events", ["finding_id"])
    op.create_index("ix_audit_finding_status_events_project_id", "audit_finding_status_events", ["project_id"])
    op.create_index("ix_audit_finding_status_events_user_id", "audit_finding_status_events", ["user_id"])


def downgrade() -> None:
    op.drop_index("ix_audit_finding_status_events_user_id", table_name="audit_finding_status_events")
    op.drop_index("ix_audit_finding_status_events_project_id", table_name="audit_finding_status_events")
    op.drop_index("ix_audit_finding_status_events_finding_id", table_name="audit_finding_status_events")
    op.drop_table("audit_finding_status_events")

    op.drop_index("ix_audit_diagnostics_user_id", table_name="audit_diagnostics")
    op.drop_index("ix_audit_diagnostics_project_id", table_name="audit_diagnostics")
    op.drop_index("ix_audit_diagnostics_session_id", table_name="audit_diagnostics")
    op.drop_table("audit_diagnostics")

    op.drop_index("uq_audit_findings_session_fingerprint", table_name="audit_findings")
    op.drop_index("ix_audit_sessions_project_created", table_name="audit_sessions")

    with op.batch_alter_table("audit_sessions") as batch_op:
        batch_op.drop_column("updated_at")
        batch_op.drop_column("audit_config_json")
        batch_op.drop_column("snapshot_id")
