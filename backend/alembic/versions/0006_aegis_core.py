"""Add Aegis read-only engineering audit tables (projects, sessions, consent, findings).

Revision ID: 0006_aegis_core
Revises: 0005_contact_aliases
Create Date: 2026-12-09
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0006_aegis_core"
down_revision: Union[str, Sequence[str], None] = "0005_contact_aliases"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "engineering_projects",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("root_path", sa.String(length=1024), nullable=False),
        sa.Column("access_mode", sa.String(length=32), nullable=False, server_default="local_fs"),
        sa.Column("default_analysis_mode", sa.String(length=32), nullable=False, server_default="deterministic_local"),
        sa.Column("cloud_ai_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("excluded_globs_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_engineering_projects_user_id", "engineering_projects", ["user_id"])

    op.create_table(
        "audit_sessions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("analysis_mode", sa.String(length=32), nullable=False, server_default="deterministic_local"),
        sa.Column("source_revision", sa.String(length=128), nullable=True),
        sa.Column("selected_agents_json", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="queued"),
        sa.Column("dedup_key", sa.String(length=64), nullable=False),
        sa.Column("worker_id", sa.String(length=64), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancel_requested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("agent_statuses_json", sa.JSON(), nullable=False),
        sa.Column("files_scanned", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("bytes_scanned", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("findings_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("summary_json", sa.JSON(), nullable=False),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["engineering_projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_sessions_project_id", "audit_sessions", ["project_id"])
    op.create_index("ix_audit_sessions_user_id", "audit_sessions", ["user_id"])
    op.create_index("ix_audit_sessions_status", "audit_sessions", ["status"])
    op.create_index("ix_audit_sessions_dedup_key", "audit_sessions", ["dedup_key"])

    op.create_table(
        "audit_consent_records",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("session_id", sa.String(length=36), nullable=False),
        sa.Column("analysis_mode", sa.String(length=32), nullable=False),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("model", sa.String(length=128), nullable=True),
        sa.Column("data_scope", sa.String(length=64), nullable=False),
        sa.Column("redacted_items_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("bytes_transmitted", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("consented_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["engineering_projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["session_id"], ["audit_sessions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_consent_records_user_id", "audit_consent_records", ["user_id"])
    op.create_index("ix_audit_consent_records_project_id", "audit_consent_records", ["project_id"])
    op.create_index("ix_audit_consent_records_session_id", "audit_consent_records", ["session_id"])

    op.create_table(
        "audit_findings",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("session_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("agent_name", sa.String(length=64), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("rule_id", sa.String(length=128), nullable=False),
        sa.Column("rule_version", sa.String(length=32), nullable=False, server_default="1.0.0"),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("classification", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("verification_status", sa.String(length=32), nullable=False),
        sa.Column("source_revision", sa.String(length=128), nullable=True),
        sa.Column("file_path", sa.String(length=1024), nullable=False),
        sa.Column("line_start", sa.Integer(), nullable=True),
        sa.Column("line_end", sa.Integer(), nullable=True),
        sa.Column("title", sa.String(length=240), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("evidence_snippet", sa.Text(), nullable=True),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("related_finding_ids_json", sa.JSON(), nullable=False),
        sa.Column("finding_status", sa.String(length=32), nullable=False, server_default="open"),
        sa.Column("false_positive_reason", sa.Text(), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["session_id"], ["audit_sessions.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["engineering_projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_findings_session_id", "audit_findings", ["session_id"])
    op.create_index("ix_audit_findings_project_id", "audit_findings", ["project_id"])
    op.create_index("ix_audit_findings_user_id", "audit_findings", ["user_id"])
    op.create_index("ix_audit_findings_fingerprint", "audit_findings", ["fingerprint"])
    op.create_index("ix_audit_findings_project_fingerprint", "audit_findings", ["project_id", "fingerprint"])


def downgrade() -> None:
    op.drop_table("audit_findings")
    op.drop_table("audit_consent_records")
    op.drop_table("audit_sessions")
    op.drop_table("engineering_projects")
