"""NEXUS AI v0.6.3 Stage B1 tests: migration 0007, persistence boundary, redaction, ownership, and status history."""
import asyncio
from datetime import datetime, timezone
from datetime import timedelta
import threading
import time
from types import SimpleNamespace
from pathlib import Path
import sqlite3
import uuid
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import event, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.aegis.agents.base import AgentDiagnostic, AgentRunResult, FindingCandidate
from app.aegis.persistence import (
    AuditPersistenceService,
    MAX_FINDINGS_PER_SESSION,
    PersistenceError,
    compute_finding_fingerprint,
)
from app.aegis.redactor import REDACTED_TOKEN
from app.db.models.aegis import (
    AuditDiagnosticRecord,
    AuditFinding,
    AuditFindingStatusEvent,
    AuditSession,
    EngineeringProject,
)
from app.db.models.identity import User
from app.schemas.aegis import (
    AuditSessionStatus,
    FindingClassification,
    FindingSeverity,
    FindingStatus,
    FindingVerificationStatus,
)

BACKEND_DIR = Path(__file__).resolve().parents[1]
VALID_SNAPSHOT_ID = "a879b343fb08c31e1f9985e82bb55943ba085dc1@snap:0123456789abcdef"


def _run_alembic(db_path: Path, action: str, revision: str) -> None:
    cfg = Config(
        str(BACKEND_DIR / "alembic.ini"),
        cmd_opts=SimpleNamespace(x=[f"db_url=sqlite+aiosqlite:///{db_path}"]),
    )
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    if action == "upgrade":
        command.upgrade(cfg, revision)
    elif action == "downgrade":
        command.downgrade(cfg, revision)
    else:
        raise ValueError(f"Unsupported alembic action: {action}")


def _make_finding(
    *,
    agent_id: str = "security_auditor",
    rule_id: str = "AEGIS-SEC-001",
    source_path: str = "app/main.py",
    line_start: int = 10,
    line_end: int = 10,
    source_revision: str = VALID_SNAPSHOT_ID,
    title: str = "Dangerous eval() call",
    description: str = "Avoid eval()",
    evidence: str = "eval(user_input)",
    suggested_fix: str = "Use ast.literal_eval()",
) -> FindingCandidate:
    return FindingCandidate(
        rule_id=rule_id,
        rule_version="1.0.0",
        agent_id=agent_id,
        classification=FindingClassification.CONFIRMED_VULNERABILITY,
        verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
        severity=FindingSeverity.HIGH,
        confidence=0.95,
        title=title,
        description=description,
        evidence=evidence,
        source_path=source_path,
        line_start=line_start,
        line_end=line_end,
        source_revision=source_revision,
        suggested_fix=suggested_fix,
    )


async def _create_migrated_sessionmaker(tmp_path: Path, name: str = "test_v063.db"):
    db_path = tmp_path / name
    await asyncio.to_thread(_run_alembic, db_path, "upgrade", "head")

    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", future=True)

    @event.listens_for(engine.sync_engine, "connect")
    def _enable_sqlite_fk(dbapi_conn, _conn_record):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    return engine, session_factory, db_path


async def _seed_user_project_session(
    session_factory,
    *,
    selected_agents: list[str] | None = None,
    status: str = AuditSessionStatus.RUNNING.value,
) -> tuple[str, str, str]:
    uid = str(uuid.uuid4())
    pid = str(uuid.uuid4())
    sid = str(uuid.uuid4())
    agents = selected_agents or ["security_auditor"]
    async with session_factory() as db:
        db.add(User(id=uid, email=f"{uid[:8]}@nexus.local", display_name="Tester"))
        await db.flush()
        db.add(EngineeringProject(id=pid, user_id=uid, name="Proj", root_path="/tmp/proj"))
        await db.flush()
        db.add(
            AuditSession(
                id=sid,
                project_id=pid,
                user_id=uid,
                selected_agents_json=agents,
                status=status,
                dedup_key=f"dedup-{sid[:8]}",
            )
        )
        await db.commit()
    return uid, pid, sid


# 1. Migration 0007 upgrade, backfill, and downgrade on disposable SQLite DB
def test_migration_0007_upgrade_backfill_and_downgrade(tmp_path: Path):
    db_path = tmp_path / "mig_test.db"
    _run_alembic(db_path, "upgrade", "0006_aegis_core")

    # Seed pre-0007 row to verify safe backfill of audit_config_json and updated_at
    conn = sqlite3.connect(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO users (id, display_name, email, is_active, preferences_json, created_at, updated_at) "
        "VALUES ('u1', 'U1', 'u1@nexus.local', 1, '{}', ?, ?)",
        (now_iso, now_iso),
    )
    conn.execute(
        "INSERT INTO engineering_projects (id, user_id, name, root_path, access_mode, default_analysis_mode, "
        "cloud_ai_enabled, excluded_globs_json, created_at, updated_at) "
        "VALUES ('p1', 'u1', 'P1', '/tmp/p1', 'local_fs', 'deterministic_local', 0, '[]', ?, ?)",
        (now_iso, now_iso),
    )
    conn.execute(
        "INSERT INTO audit_sessions (id, project_id, user_id, analysis_mode, selected_agents_json, status, "
        "dedup_key, agent_statuses_json, files_scanned, bytes_scanned, findings_count, summary_json, created_at) "
        "VALUES ('s1', 'p1', 'u1', 'deterministic_local', '[]', 'queued', 'k1', '{}', 0, 0, 0, '{}', ?)",
        (now_iso,),
    )
    conn.commit()
    conn.close()

    _run_alembic(db_path, "upgrade", "head")

    conn = sqlite3.connect(db_path)
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert {"audit_diagnostics", "audit_finding_status_events"} <= tables
    row = conn.execute("SELECT snapshot_id, audit_config_json, updated_at FROM audit_sessions WHERE id='s1'").fetchone()
    assert row is not None and row[0] is None and row[1] == "{}" and row[2] == now_iso
    conn.close()

    _run_alembic(db_path, "downgrade", "0006_aegis_core")
    conn = sqlite3.connect(db_path)
    tables_after = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert "audit_diagnostics" not in tables_after
    assert "audit_finding_status_events" not in tables_after
    conn.close()


# 2. Duplicate (session_id, fingerprint) preflight aborts migration 0007 without altering data
def test_migration_0007_aborts_on_duplicate_fingerprints(tmp_path: Path):
    db_path = tmp_path / "dup_mig.db"
    _run_alembic(db_path, "upgrade", "0006_aegis_core")

    conn = sqlite3.connect(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO users (id, display_name, email, is_active, preferences_json, created_at, updated_at) "
        "VALUES ('u1', 'U1', 'u1@nexus.local', 1, '{}', ?, ?)",
        (now_iso, now_iso),
    )
    conn.execute(
        "INSERT INTO engineering_projects (id, user_id, name, root_path, access_mode, default_analysis_mode, "
        "cloud_ai_enabled, excluded_globs_json, created_at, updated_at) "
        "VALUES ('p1', 'u1', 'P1', '/tmp/p1', 'local_fs', 'deterministic_local', 0, '[]', ?, ?)",
        (now_iso, now_iso),
    )
    conn.execute(
        "INSERT INTO audit_sessions (id, project_id, user_id, analysis_mode, selected_agents_json, status, "
        "dedup_key, agent_statuses_json, files_scanned, bytes_scanned, findings_count, summary_json, created_at) "
        "VALUES ('s1', 'p1', 'u1', 'deterministic_local', '[]', 'completed', 'k1', '{}', 1, 10, 2, '{}', ?)",
        (now_iso,),
    )
    for fid in ("f1", "f2"):
        conn.execute(
            "INSERT INTO audit_findings (id, session_id, project_id, user_id, agent_name, category, rule_id, "
            "rule_version, fingerprint, classification, severity, confidence, verification_status, file_path, "
            "title, description, remediation, related_finding_ids_json, finding_status, first_seen_at, "
            "last_seen_at, created_at, updated_at) "
            "VALUES (?, 's1', 'p1', 'u1', 'security_auditor', 'security', 'R1', '1.0.0', 'DUP_FP', "
            "'probable_issue', 'high', 0.9, 'deterministic_verified', 'a.py', 'T', 'D', 'Fix', '[]', 'open', ?, ?, ?, ?)",
            (fid, now_iso, now_iso, now_iso, now_iso),
        )
    conn.commit()
    conn.close()

    with pytest.raises(RuntimeError, match="duplicate"):
        _run_alembic(db_path, "upgrade", "head")

    # Verify historical rows were NOT deleted or modified
    conn = sqlite3.connect(db_path)
    count = conn.execute("SELECT COUNT(*) FROM audit_findings WHERE fingerprint='DUP_FP'").fetchone()[0]
    assert count == 2
    conn.close()


# 3. Atomic finding & diagnostic persistence, redaction, fingerprint determinism, partial status
def test_atomic_persistence_redaction_fingerprints_and_partial_status(tmp_path: Path):
    asyncio.run(_impl_test_atomic_persistence_redaction_fingerprints_and_partial_status(tmp_path))


async def _impl_test_atomic_persistence_redaction_fingerprints_and_partial_status(tmp_path: Path):
    engine, sf, _ = await _create_migrated_sessionmaker(tmp_path)
    try:
        uid, pid, sid = await _seed_user_project_session(
            sf, selected_agents=["security_auditor", "code_review"]
        )
        svc = AuditPersistenceService()
        secret = "AKIAIOSFODNN7EXAMPLE"
        f1 = _make_finding(
            title=f"Secret {secret}",
            description=f"Desc {secret}",
            evidence=f"KEY = '{secret}'",
            suggested_fix=f"Rotate {secret}",
        )
        assert compute_finding_fingerprint(f1) == compute_finding_fingerprint(f1)

        results = {
            "security_auditor": AgentRunResult(
                agent_id="security_auditor",
                status="completed",
                source_revision=VALID_SNAPSHOT_ID,
                findings=[f1],
                diagnostics=[AgentDiagnostic(code="SYNTAX_ERROR", message=f"Near {secret}", source_path="app/bad.py")],
                files_inspected=5,
                bytes_inspected=1024,
            ),
            "code_review": AgentRunResult(
                agent_id="code_review",
                status="partial",
                source_revision=VALID_SNAPSHOT_ID,
                findings=[],
                diagnostics=[AgentDiagnostic(code="AGENT_FILE_BUDGET_EXCEEDED", message="File cap reached")],
                files_inspected=2,
                bytes_inspected=512,
            ),
        }

        async with sf() as db:
            sess = await svc.persist_run_results(
                db,
                session_id=sid,
                project_id=pid,
                user_id=uid,
                snapshot_id=VALID_SNAPSHOT_ID,
                results=results,
            )
            assert sess.status == AuditSessionStatus.PARTIALLY_COMPLETED.value
            assert sess.findings_count == 1
            assert sess.files_scanned == 7
            assert sess.bytes_scanned == 1536
            assert sess.snapshot_id == VALID_SNAPSHOT_ID

            persisted_findings = (await db.execute(select(AuditFinding).where(AuditFinding.session_id == sid))).scalars().all()
            assert len(persisted_findings) == 1
            pf = persisted_findings[0]
            for val in (pf.title, pf.description, pf.evidence_snippet or "", pf.remediation):
                assert secret not in val
                assert REDACTED_TOKEN in val

            persisted_diags = (await db.execute(select(AuditDiagnosticRecord).where(AuditDiagnosticRecord.session_id == sid))).scalars().all()
            assert len(persisted_diags) == 2
            assert all(secret not in d.safe_message for d in persisted_diags)
    finally:
        await engine.dispose()


# 4. Simulated mid-transaction failure rolls back findings and marks session failed in separate transaction
def test_mid_transaction_failure_rolls_back_and_marks_failed_separately(tmp_path: Path, monkeypatch):
    asyncio.run(_impl_test_mid_transaction_failure_rolls_back_and_marks_failed_separately(tmp_path, monkeypatch))


async def _impl_test_mid_transaction_failure_rolls_back_and_marks_failed_separately(tmp_path: Path, monkeypatch):
    engine, sf, _ = await _create_migrated_sessionmaker(tmp_path)
    try:
        uid, pid, sid = await _seed_user_project_session(sf, selected_agents=["security_auditor"])
        svc = AuditPersistenceService()
        f1 = _make_finding()
        results = {
            "security_auditor": AgentRunResult(
                agent_id="security_auditor",
                status="completed",
                source_revision=VALID_SNAPSHOT_ID,
                findings=[f1],
                diagnostics=[],
                files_inspected=1,
                bytes_inspected=64,
            )
        }

        async with sf() as db:
            orig_commit = db.commit
            failed_once = False

            async def _boom_commit():
                nonlocal failed_once
                if not failed_once:
                    failed_once = True
                    raise RuntimeError("simulated disk commit failure")
                return await orig_commit()

            monkeypatch.setattr(db, "commit", _boom_commit)
            with pytest.raises(PersistenceError) as exc_info:
                await svc.persist_run_results(
                    db, session_id=sid, project_id=pid, user_id=uid, snapshot_id=VALID_SNAPSHOT_ID, results=results
                )
            assert exc_info.value.code == "PERSISTENCE_FAILED"

        async with sf() as verify_db:
            sess = (await verify_db.execute(select(AuditSession).where(AuditSession.id == sid))).scalar_one()
            assert sess.status == AuditSessionStatus.FAILED.value
            assert sess.error_code == "PERSISTENCE_FAILED"
            findings = (await verify_db.execute(select(AuditFinding).where(AuditFinding.session_id == sid))).scalars().all()
            assert findings == []
    finally:
        await engine.dispose()


# 5. Ownership, cross-project, wrong-session, provenance, invalid agent, duplicate, limit, and model_construct bypasses
def test_ownership_provenance_limits_duplicates_and_model_construct_rejection(tmp_path: Path):
    asyncio.run(_impl_test_ownership_provenance_limits_duplicates_and_model_construct_rejection(tmp_path))


async def _impl_test_ownership_provenance_limits_duplicates_and_model_construct_rejection(tmp_path: Path):
    engine, sf, _ = await _create_migrated_sessionmaker(tmp_path)
    try:
        uid1, pid1, sid1 = await _seed_user_project_session(sf, selected_agents=["security_auditor"])
        uid2, pid2, _ = await _seed_user_project_session(sf, selected_agents=["security_auditor"])
        svc = AuditPersistenceService()

        valid_res = {
            "security_auditor": AgentRunResult(
                agent_id="security_auditor",
                status="completed",
                source_revision=VALID_SNAPSHOT_ID,
                findings=[_make_finding()],
            )
        }

        # Cross-user rejection
        async with sf() as db:
            with pytest.raises(PersistenceError) as exc:
                await svc.persist_run_results(
                    db, session_id=sid1, project_id=pid1, user_id=uid2, snapshot_id=VALID_SNAPSHOT_ID, results=valid_res
                )
            assert exc.value.code == "PROJECT_NOT_FOUND"

        # Cross-project rejection
        async with sf() as db:
            with pytest.raises(PersistenceError) as exc:
                await svc.persist_run_results(
                    db, session_id=sid1, project_id=pid2, user_id=uid2, snapshot_id=VALID_SNAPSHOT_ID, results=valid_res
                )
            assert exc.value.code == "SESSION_NOT_FOUND"

        # Invalid agent identity
        async with sf() as db:
            with pytest.raises(PersistenceError) as exc:
                await svc.persist_run_results(
                    db,
                    session_id=sid1,
                    project_id=pid1,
                    user_id=uid1,
                    snapshot_id=VALID_SNAPSHOT_ID,
                    results={"rogue_agent": valid_res["security_auditor"]},
                )
            assert exc.value.code == "INVALID_AGENT_ID"

        # Fabricated provenance (wrong snapshot_id on finding)
        _, pid3, sid3 = await _seed_user_project_session(sf, selected_agents=["security_auditor"])
        async with sf() as db:
            sess3 = (await db.execute(select(AuditSession).where(AuditSession.id == sid3))).scalar_one()
            u3 = sess3.user_id
            bad_rev_finding = _make_finding(source_revision="other@snap:ffffffffffffffff")
            with pytest.raises(PersistenceError) as exc:
                await svc.persist_run_results(
                    db,
                    session_id=sid3,
                    project_id=pid3,
                    user_id=u3,
                    snapshot_id=VALID_SNAPSHOT_ID,
                    results={
                        "security_auditor": AgentRunResult(
                            agent_id="security_auditor",
                            status="completed",
                            source_revision=VALID_SNAPSHOT_ID,
                            findings=[bad_rev_finding],
                        )
                    },
                )
            assert exc.value.code == "PROVENANCE_MISMATCH"

        # Duplicate finding fingerprint within same session
        u4, pid4, sid4 = await _seed_user_project_session(sf, selected_agents=["security_auditor"])
        async with sf() as db:
            dup_f = _make_finding()
            with pytest.raises(PersistenceError) as exc:
                await svc.persist_run_results(
                    db,
                    session_id=sid4,
                    project_id=pid4,
                    user_id=u4,
                    snapshot_id=VALID_SNAPSHOT_ID,
                    results={
                        "security_auditor": AgentRunResult(
                            agent_id="security_auditor",
                            status="completed",
                            source_revision=VALID_SNAPSHOT_ID,
                            findings=[dup_f, dup_f],
                        )
                    },
                )
            assert exc.value.code == "DUPLICATE_FINDING_FINGERPRINT"

        # model_construct() unredacted secret bypass rejected fail-closed
        u5, pid5, sid5 = await _seed_user_project_session(sf, selected_agents=["security_auditor"])
        async with sf() as db:
            bypass_f = FindingCandidate.model_construct(
                rule_id="AEGIS-SEC-001",
                rule_version="1.0.0",
                agent_id="security_auditor",
                classification=FindingClassification.INFORMATIONAL,
                verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                severity=FindingSeverity.LOW,
                confidence=0.8,
                title="Smuggled AKIAIOSFODNN7EXAMPLE",
                description="Desc",
                evidence="line",
                source_path="app/main.py",
                line_start=1,
                line_end=1,
                source_revision=VALID_SNAPSHOT_ID,
                suggested_fix="Fix",
            )
            bypass_res = AgentRunResult.model_construct(
                agent_id="security_auditor",
                status="completed",
                source_revision=VALID_SNAPSHOT_ID,
                findings=[bypass_f],
                diagnostics=[],
            )
            with pytest.raises(PersistenceError) as exc:
                await svc.persist_run_results(
                    db,
                    session_id=sid5,
                    project_id=pid5,
                    user_id=u5,
                    snapshot_id=VALID_SNAPSHOT_ID,
                    results={"security_auditor": bypass_res},
                )
            assert exc.value.code == "REDACTION_BYPASS_DETECTED"

        # Finding count payload limit enforced
        u6, pid6, sid6 = await _seed_user_project_session(sf, selected_agents=["security_auditor"])
        async with sf() as db:
            too_many = [_make_finding(line_start=i + 1, line_end=i + 1) for i in range(MAX_FINDINGS_PER_SESSION + 1)]
            with pytest.raises(PersistenceError) as exc:
                await svc.persist_run_results(
                    db,
                    session_id=sid6,
                    project_id=pid6,
                    user_id=u6,
                    snapshot_id=VALID_SNAPSHOT_ID,
                    results={
                        "security_auditor": AgentRunResult(
                            agent_id="security_auditor",
                            status="completed",
                            source_revision=VALID_SNAPSHOT_ID,
                            findings=too_many,
                        )
                    },
                )
            assert exc.value.code == "FINDING_LIMIT_EXCEEDED"
    finally:
        await engine.dispose()


# 6. Finding status transitions, atomic status events, concurrent conflict protection, and cascade deletion
def test_finding_status_transitions_history_concurrency_and_project_cascade(tmp_path: Path):
    asyncio.run(_impl_test_finding_status_transitions_history_concurrency_and_project_cascade(tmp_path))


async def _impl_test_finding_status_transitions_history_concurrency_and_project_cascade(tmp_path: Path):
    engine, sf, _ = await _create_migrated_sessionmaker(tmp_path)
    try:
        uid, pid, sid = await _seed_user_project_session(sf, selected_agents=["security_auditor"])
        svc = AuditPersistenceService()

        async with sf() as db:
            await svc.persist_run_results(
                db,
                session_id=sid,
                project_id=pid,
                user_id=uid,
                snapshot_id=VALID_SNAPSHOT_ID,
                results={
                    "security_auditor": AgentRunResult(
                        agent_id="security_auditor",
                        status="completed",
                        source_revision=VALID_SNAPSHOT_ID,
                        findings=[_make_finding()],
                    )
                },
            )
            finding = (await db.execute(select(AuditFinding).where(AuditFinding.session_id == sid))).scalar_one()
            fid = finding.id

            # false_positive without reason rejected
            with pytest.raises(PersistenceError) as exc:
                await svc.update_finding_status(
                    db, finding_id=fid, user_id=uid, new_status=FindingStatus.FALSE_POSITIVE, reason="   "
                )
            assert exc.value.code == "REASON_REQUIRED"

            # Valid transition open -> false_positive with secret in reason (redacted)
            secret = "AKIAIOSFODNN7EXAMPLE"
            updated, ev1 = await svc.update_finding_status(
                db,
                finding_id=fid,
                user_id=uid,
                new_status=FindingStatus.FALSE_POSITIVE,
                reason=f"Test fixture key {secret}",
                expected_current_status=FindingStatus.OPEN,
            )
            assert updated.finding_status == FindingStatus.FALSE_POSITIVE.value
            assert secret not in (updated.false_positive_reason or "")
            assert REDACTED_TOKEN in (ev1.reason or "")

            # Invalid transition false_positive -> resolved rejected
            with pytest.raises(PersistenceError) as exc:
                await svc.update_finding_status(db, finding_id=fid, user_id=uid, new_status=FindingStatus.RESOLVED)
            assert exc.value.code == "INVALID_STATUS_TRANSITION"

            # Concurrent status conflict rejected
            with pytest.raises(PersistenceError) as exc:
                await svc.update_finding_status(
                    db,
                    finding_id=fid,
                    user_id=uid,
                    new_status=FindingStatus.REOPENED,
                    expected_current_status=FindingStatus.OPEN,
                )
            assert exc.value.code == "CONCURRENT_STATUS_CONFLICT"

            # Project deletion permanently cascades sessions, findings, diagnostics, and status events
            proj = (await db.execute(select(EngineeringProject).where(EngineeringProject.id == pid))).scalar_one()
            await db.delete(proj)
            await db.commit()

            assert (await db.execute(select(AuditSession).where(AuditSession.project_id == pid))).scalars().all() == []
            assert (await db.execute(select(AuditFinding).where(AuditFinding.project_id == pid))).scalars().all() == []
            assert (await db.execute(select(AuditFindingStatusEvent).where(AuditFindingStatusEvent.project_id == pid))).scalars().all() == []
    finally:
        await engine.dispose()


# =============================================================================
# Stage B2.1 Adversarial Tests: Migration 0008, Execution, Concurrency & Fencing
# =============================================================================
from app.aegis.agents.registry import SpecialistAgentRegistry
from app.aegis.execution import (
    AuditExecutionService,
    ExecutionError,
    MAX_EXECUTION_ATTEMPTS,
    compute_session_dedup_key,
)
from app.schemas.aegis import AccessMode, AnalysisMode, AuditBudgetConfig, AuditSessionCreateRequest


def test_migration_0008_upgrade_backfill_partial_index_preflight_and_downgrade(tmp_path: Path):
    db_path = tmp_path / "mig_0008.db"
    _run_alembic(db_path, "upgrade", "0007_aegis_persistence_and_history")

    conn = sqlite3.connect(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    uid, pid = str(uuid.uuid4()), str(uuid.uuid4())
    s_queued, s_done = str(uuid.uuid4()), str(uuid.uuid4())
    conn.execute("INSERT INTO users (id, email, display_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?)", (uid, "m8@nexus.local", "M8", now_iso, now_iso))
    conn.execute(
        "INSERT INTO engineering_projects (id, user_id, name, root_path, access_mode, default_analysis_mode, cloud_ai_enabled, excluded_globs_json, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, 'local_fs', 'deterministic_local', 0, '[]', ?, ?)",
        (pid, uid, "M8Proj", str(tmp_path), now_iso, now_iso),
    )
    for sid, st, dk in [(s_queued, "queued", "dk-1"), (s_done, "completed", "dk-1")]:
        conn.execute(
            "INSERT INTO audit_sessions (id, project_id, user_id, analysis_mode, selected_agents_json, audit_config_json, status, dedup_key, agent_statuses_json, files_scanned, bytes_scanned, findings_count, summary_json, created_at, updated_at) "
            "VALUES (?, ?, ?, 'deterministic_local', '[\"security_auditor\"]', '{}', ?, ?, '{}', 0, 0, 0, '{}', ?, ?)",
            (sid, pid, uid, st, dk, now_iso, now_iso),
        )
    conn.commit()
    conn.close()

    # Upgrade 0007 -> 0008
    _run_alembic(db_path, "upgrade", "0008_aegis_active_session_dedup_and_attempts")

    conn = sqlite3.connect(db_path)
    attempts = dict(conn.execute("SELECT id, attempt_count FROM audit_sessions").fetchall())
    assert attempts[s_queued] == 0
    assert attempts[s_done] == 1

    idx_sql = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='index' AND name='uq_audit_sessions_active_dedup'"
    ).fetchone()
    assert idx_sql is not None
    assert "WHERE status IN ('queued', 'running')" in idx_sql[0]
    conn.close()

    # Downgrade 0008 -> 0007
    _run_alembic(db_path, "downgrade", "0007_aegis_persistence_and_history")
    conn = sqlite3.connect(db_path)
    assert conn.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND name='uq_audit_sessions_active_dedup'"
    ).fetchone() is None
    cols = {r[1] for r in conn.execute("PRAGMA table_info('audit_sessions')").fetchall()}
    assert "attempt_count" not in cols

    # Preflight abort on duplicate active (project_id, dedup_key)
    s_dup = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO audit_sessions (id, project_id, user_id, analysis_mode, selected_agents_json, audit_config_json, status, dedup_key, agent_statuses_json, files_scanned, bytes_scanned, findings_count, summary_json, created_at, updated_at) "
        "VALUES (?, ?, ?, 'deterministic_local', '[\"security_auditor\"]', '{}', 'running', 'dk-1', '{}', 0, 0, 0, '{}', ?, ?)",
        (s_dup, pid, uid, now_iso, now_iso),
    )
    conn.commit()
    conn.close()

    with pytest.raises(RuntimeError, match="Migration 0008 aborted"):
        _run_alembic(db_path, "upgrade", "0008_aegis_active_session_dedup_and_attempts")


def test_b21_concurrent_dedup_terminal_reuse_and_integrity_error_classification(tmp_path: Path, monkeypatch):
    asyncio.run(_impl_test_b21_concurrent_dedup_terminal_reuse_and_integrity_error_classification(tmp_path, monkeypatch))


async def _impl_test_b21_concurrent_dedup_terminal_reuse_and_integrity_error_classification(tmp_path: Path, monkeypatch):
    engine, sf, _ = await _create_migrated_sessionmaker(tmp_path, "b21_dedup.db")
    svc = AuditExecutionService()
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "main.py").write_text("print('ok')\n", encoding="utf-8")

    try:
        uid, pid = str(uuid.uuid4()), str(uuid.uuid4())
        async with sf() as db:
            db.add(User(id=uid, email="dedup@nexus.local", display_name="Dedup"))
            await db.flush()
            db.add(EngineeringProject(id=pid, user_id=uid, name="DedupProj", root_path=str(repo_dir)))
            await db.commit()

        # Concurrent identical create_session() calls: exactly 1 succeeds, 1 gets ACTIVE_AUDIT_EXISTS
        async def _try_create():
            async with sf() as db:
                return await svc.create_session(
                    db, user_id=uid, project_id=pid, selected_agents=["security_auditor"]
                )

        outcomes = await asyncio.gather(_try_create(), _try_create(), return_exceptions=True)
        successes = [o for o in outcomes if isinstance(o, AuditSession)]
        errors = [o for o in outcomes if isinstance(o, ExecutionError)]
        assert len(successes) == 1
        assert len(errors) == 1
        assert errors[0].code == "ACTIVE_AUDIT_EXISTS"

        # Transition active session to terminal -> dedup key can now be reused
        async with sf() as db:
            cancelled_queued = await svc.request_cancel(db, user_id=uid, session_id=successes[0].id)
            assert cancelled_queued.status == AuditSessionStatus.CANCELLED.value
            reused = await svc.create_session(
                db, user_id=uid, project_id=pid, selected_agents=["security_auditor"]
            )
            assert reused.id != successes[0].id
            assert reused.status == AuditSessionStatus.QUEUED.value

        # Unrelated IntegrityError must NOT be misclassified as ACTIVE_AUDIT_EXISTS
        from sqlalchemy.exc import IntegrityError as SAIntegrityError

        async with sf() as db:
            async def _boom_commit():
                raise SAIntegrityError(
                    "INSERT INTO audit_sessions ...",
                    {},
                    Exception("FOREIGN KEY constraint failed"),
                )

            monkeypatch.setattr(db, "commit", _boom_commit)
            with pytest.raises(ExecutionError) as exc_info:
                await svc.create_session(
                    db, user_id=uid, project_id=pid, selected_agents=["code_review"]
                )
            assert exc_info.value.code == "SESSION_INTEGRITY_ERROR"
            assert "FOREIGN KEY" not in str(exc_info.value)
    finally:
        await engine.dispose()


def test_b21_lease_recovery_fencing_attempt_exhaustion_and_expired_worker_rejection(tmp_path: Path):
    asyncio.run(_impl_test_b21_lease_recovery_fencing_attempt_exhaustion_and_expired_worker_rejection(tmp_path))


async def _impl_test_b21_lease_recovery_fencing_attempt_exhaustion_and_expired_worker_rejection(tmp_path: Path):
    engine, sf, _ = await _create_migrated_sessionmaker(tmp_path, "b21_lease.db")
    svc = AuditExecutionService()
    pers = AuditPersistenceService()
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("eval(user_input)\n", encoding="utf-8")

    try:
        uid, pid = str(uuid.uuid4()), str(uuid.uuid4())
        async with sf() as db:
            db.add(User(id=uid, email="lease@nexus.local", display_name="Lease"))
            await db.flush()
            db.add(EngineeringProject(id=pid, user_id=uid, name="LeaseProj", root_path=str(repo_dir)))
            await db.commit()

        t0 = datetime.now(timezone.utc)
        async with sf() as db:
            sess = await svc.create_session(db, user_id=uid, project_id=pid, selected_agents=["security_auditor"])
            sess_id = sess.id
            claimed, w1 = await svc.claim_session(
                db, user_id=uid, session_id=sess_id, worker_id="worker-1", lease_seconds=60, now=t0
            )
            assert claimed.attempt_count == 1
            assert w1 == "worker-1"

            # Expired W1 BEFORE W2 reclaims: cannot persist, fail, time out, or finalize cancellation
            t_expired = t0 + timedelta(seconds=120)
            valid_res = {
                "security_auditor": AgentRunResult(
                    agent_id="security_auditor",
                    status="completed",
                    source_revision=VALID_SNAPSHOT_ID,
                    findings=[_make_finding()],
                )
            }
            with pytest.raises(PersistenceError) as e_persist:
                await pers.persist_run_results(
                    db,
                    session_id=sess_id,
                    project_id=pid,
                    user_id=uid,
                    snapshot_id=VALID_SNAPSHOT_ID,
                    results=valid_res,
                    expected_worker_id=w1,
                    now=t_expired,
                )
            assert e_persist.value.code == "STALE_WORKER_CONFLICT"

            with pytest.raises(PersistenceError) as e_fail:
                await pers.mark_session_failed(
                    db, session_id=sess_id, user_id=uid, error_code="ERR", expected_worker_id=w1, now=t_expired
                )
            assert e_fail.value.code == "STALE_WORKER_CONFLICT"

            with pytest.raises(ExecutionError) as e_to:
                await svc.mark_session_timed_out(
                    db, user_id=uid, session_id=sess_id, expected_worker_id=w1, now=t_expired
                )
            assert e_to.value.code == "STALE_WORKER_CONFLICT"

            with pytest.raises(ExecutionError) as e_can:
                await svc.finalize_cancelled(
                    db, user_id=uid, session_id=sess_id, expected_worker_id=w1, now=t_expired
                )
            assert e_can.value.code == "STALE_WORKER_CONFLICT"

            # W2 reclaims expired session (attempt 2)
            reclaimed, w2 = await svc.reclaim_expired_session(
                db, user_id=uid, session_id=sess_id, worker_id="worker-2", lease_seconds=300, now=t_expired
            )
            assert reclaimed.attempt_count == MAX_EXECUTION_ATTEMPTS
            assert w2 == "worker-2"

            # W1 still fenced out after W2 reclaim; W2 completes cleanly
            with pytest.raises(PersistenceError) as e_w1_after:
                await pers.persist_run_results(
                    db,
                    session_id=sess_id,
                    project_id=pid,
                    user_id=uid,
                    snapshot_id=VALID_SNAPSHOT_ID,
                    results=valid_res,
                    expected_worker_id=w1,
                    now=t_expired,
                )
            assert e_w1_after.value.code == "STALE_WORKER_CONFLICT"

            completed = await svc.execute_claimed_session(
                db, user_id=uid, session_id=sess_id, worker_id=w2
            )
            assert completed.status == AuditSessionStatus.COMPLETED.value
            assert completed.findings_count >= 1

        # Attempt exhaustion: second expiry transitions to timed_out via expire_stale_session()
        async with sf() as db:
            sess2 = await svc.create_session(db, user_id=uid, project_id=pid, selected_agents=["security_auditor"])
            sess2_id = sess2.id
            await svc.claim_session(db, user_id=uid, session_id=sess2_id, worker_id="w-a", lease_seconds=30, now=t0)
            await svc.reclaim_expired_session(
                db, user_id=uid, session_id=sess2_id, worker_id="w-b", lease_seconds=30, now=t0 + timedelta(seconds=40)
            )
            with pytest.raises(ExecutionError) as e_max:
                await svc.reclaim_expired_session(
                    db, user_id=uid, session_id=sess2_id, worker_id="w-c", lease_seconds=30, now=t0 + timedelta(seconds=90)
                )
            assert e_max.value.code == "SESSION_NOT_RECLAIMABLE"

            expired = await svc.expire_stale_session(
                db, user_id=uid, session_id=sess2_id, now=t0 + timedelta(seconds=90)
            )
            assert expired.status == AuditSessionStatus.TIMED_OUT.value
            assert expired.error_code == "LEASE_EXPIRED"
    finally:
        await engine.dispose()


def test_b21_cancellation_races_timeout_isolation_privacy_and_cross_user(tmp_path: Path):
    asyncio.run(_impl_test_b21_cancellation_races_timeout_isolation_privacy_and_cross_user(tmp_path))


async def _impl_test_b21_cancellation_races_timeout_isolation_privacy_and_cross_user(tmp_path: Path):
    engine, sf, _ = await _create_migrated_sessionmaker(tmp_path, "b21_races.db")
    svc = AuditExecutionService()
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "main.py").write_text("x = 1\n", encoding="utf-8")

    try:
        u1, u2 = str(uuid.uuid4()), str(uuid.uuid4())
        p1, p_bridge = str(uuid.uuid4()), str(uuid.uuid4())
        async with sf() as db:
            db.add_all([
                User(id=u1, email="u1@nexus.local", display_name="U1"),
                User(id=u2, email="u2@nexus.local", display_name="U2"),
            ])
            await db.flush()
            db.add_all([
                EngineeringProject(id=p1, user_id=u1, name="P1", root_path=str(repo_dir), access_mode=AccessMode.LOCAL_FS.value),
                EngineeringProject(id=p_bridge, user_id=u1, name="PBridge", root_path=str(repo_dir), access_mode=AccessMode.LOCAL_BRIDGE.value),
            ])
            await db.commit()

        # 1. Privacy & bridge mode rejection
        async with sf() as db:
            for bad_mode in (AnalysisMode.OPT_IN_CLOUD_AI, AnalysisMode.LOCAL_AI):
                with pytest.raises(ExecutionError) as e_mode:
                    await svc.create_session(db, user_id=u1, project_id=p1, analysis_mode=bad_mode)
                assert e_mode.value.code == "UNSUPPORTED_ANALYSIS_MODE"

            with pytest.raises(ExecutionError) as e_bridge:
                await svc.create_session(db, user_id=u1, project_id=p_bridge)
            assert e_bridge.value.code == "UNSUPPORTED_ACCESS_MODE"

            # Strict schema rejects unknown fields
            with pytest.raises(Exception):
                AuditSessionCreateRequest.model_validate({"selected_agents": ["security_auditor"], "extra_field": 1})

        # 2. Cancellation immediately before lease expiry (worker finalizes)
        t0 = datetime.now(timezone.utc)
        async with sf() as db:
            s_pre = await svc.create_session(db, user_id=u1, project_id=p1, selected_agents=["security_auditor"])
            s_pre_id = s_pre.id
            # Cross-user claim / cancel / reclaim fail closed
            with pytest.raises(ExecutionError):
                await svc.claim_session(db, user_id=u2, session_id=s_pre_id)
            with pytest.raises(ExecutionError):
                await svc.request_cancel(db, user_id=u2, session_id=s_pre_id)

            _, w1 = await svc.claim_session(db, user_id=u1, session_id=s_pre_id, worker_id="w-pre", lease_seconds=60, now=t0)
            await svc.request_cancel(db, user_id=u1, session_id=s_pre_id, now=t0 + timedelta(seconds=50))
            fin = await svc.finalize_cancelled(
                db, user_id=u1, session_id=s_pre_id, expected_worker_id=w1, now=t0 + timedelta(seconds=55)
            )
            assert fin.status == AuditSessionStatus.CANCELLED.value

        # 3. Cancellation immediately after lease expiry + concurrent reclaim vs cancel recovery
        async with sf() as db:
            s_post = await svc.create_session(db, user_id=u1, project_id=p1, selected_agents=["security_auditor"])
            s_post_id = s_post.id
            await svc.claim_session(db, user_id=u1, session_id=s_post_id, worker_id="w-post", lease_seconds=60, now=t0)
            await svc.request_cancel(db, user_id=u1, session_id=s_post_id, now=t0 + timedelta(seconds=65))

            t_after = t0 + timedelta(seconds=70)
            with pytest.raises(ExecutionError) as e_rec:
                await svc.reclaim_expired_session(db, user_id=u1, session_id=s_post_id, worker_id="w-new", now=t_after)
            assert e_rec.value.code == "SESSION_NOT_RECLAIMABLE"

            # Cross-user cancel recovery fails closed
            with pytest.raises(ExecutionError):
                await svc.finalize_expired_cancelled_session(db, user_id=u2, session_id=s_post_id, now=t_after)

            fin_exp = await svc.finalize_expired_cancelled_session(db, user_id=u1, session_id=s_post_id, now=t_after)
            assert fin_exp.status == AuditSessionStatus.CANCELLED.value
            assert fin_exp.error_code == "CANCELLED_AFTER_LEASE_EXPIRY"

        # 4. Timeout signals cancel_event, prevents subsequent agents, persists zero late findings
        executed_agents: list[str] = []

        class _SlowRegistry(SpecialistAgentRegistry):
            def list_agent_ids(self) -> list[str]:
                return ["code_review", "security_auditor"]

            def run_agent(self, agent_id, provider, **kwargs):
                executed_agents.append(agent_id)
                if agent_id == "code_review":
                    time.sleep(0.25)
                return AgentRunResult(
                    agent_id=agent_id,
                    status="completed",
                    source_revision=provider.get_source_revision(),
                    findings=[],
                )

        slow_svc = AuditExecutionService(registry=_SlowRegistry())
        cancel_token = threading.Event()
        async with sf() as db:
            s_to = await slow_svc.create_session(
                db, user_id=u1, project_id=p1, selected_agents=["code_review", "security_auditor"]
            )
            s_to_id = s_to.id
            res_to = await slow_svc.execute_session(
                db,
                user_id=u1,
                session_id=s_to_id,
                timeout_seconds=0.05,
                cancel_event=cancel_token,
            )
            assert res_to.status == AuditSessionStatus.TIMED_OUT.value
            assert cancel_token.is_set() is True
            # Wait for background thread to exit; second agent must never have started
            await asyncio.sleep(0.3)
            assert executed_agents == ["code_review"]
            findings = (await db.execute(select(AuditFinding).where(AuditFinding.session_id == s_to_id))).scalars().all()
            assert len(findings) == 0

        # 5. Timeout-vs-cancellation race: if cancel_requested_at is set before timeout finalizes, cancellation wins
        class _CancelRaceRegistry(SpecialistAgentRegistry):
            def list_agent_ids(self) -> list[str]:
                return ["security_auditor"]

            def run_agent(self, agent_id, provider, **kwargs):
                time.sleep(0.25)
                return AgentRunResult(
                    agent_id=agent_id,
                    status="completed",
                    source_revision=provider.get_source_revision(),
                    findings=[],
                )

        race_svc = AuditExecutionService(registry=_CancelRaceRegistry())
        async with sf() as db:
            s_race = await race_svc.create_session(db, user_id=u1, project_id=p1, selected_agents=["security_auditor"])
            s_race_id = s_race.id
            _, w_race = await race_svc.claim_session(db, user_id=u1, session_id=s_race_id, worker_id="w-race")

            async def _request_cancel_mid_run():
                await asyncio.sleep(0.02)
                async with sf() as db2:
                    await race_svc.request_cancel(db2, user_id=u1, session_id=s_race_id)

            cancel_task = asyncio.create_task(_request_cancel_mid_run())
            race_res = await race_svc.execute_claimed_session(
                db, user_id=u1, session_id=s_race_id, worker_id=w_race, timeout_seconds=0.08
            )
            await cancel_task
            assert race_res.status == AuditSessionStatus.CANCELLED.value
    finally:
        await engine.dispose()


# =============================================================================
# Stage B2.1 Security Review Remediation Tests (B21-REV-01 through B21-REV-05)
# =============================================================================
from sqlalchemy import update
import app.aegis.execution as execution_mod
from app.aegis.repo_access import RepoAccessError


def test_b21_rev01_pre_execution_fencing_blocks_repo_access_and_agents(tmp_path: Path, monkeypatch):
    asyncio.run(_impl_test_b21_rev01_pre_execution_fencing_blocks_repo_access_and_agents(tmp_path, monkeypatch))


async def _impl_test_b21_rev01_pre_execution_fencing_blocks_repo_access_and_agents(tmp_path: Path, monkeypatch):
    engine, sf, _ = await _create_migrated_sessionmaker(tmp_path, "b21_rev01.db")
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "main.py").write_text("x = 1\n", encoding="utf-8")

    worker_thread_calls = 0
    orig_worker_fn = execution_mod._run_agents_in_worker_thread

    def _spy_worker(**kwargs):
        nonlocal worker_thread_calls
        worker_thread_calls += 1
        return orig_worker_fn(**kwargs)

    monkeypatch.setattr(execution_mod, "_run_agents_in_worker_thread", _spy_worker)
    svc = AuditExecutionService()

    try:
        uid, pid = str(uuid.uuid4()), str(uuid.uuid4())
        async with sf() as db:
            db.add(User(id=uid, email="rev01@nexus.local", display_name="Rev01"))
            await db.flush()
            db.add(EngineeringProject(id=pid, user_id=uid, name="Rev01Proj", root_path=str(repo_dir)))
            await db.commit()

        # 1. Queued session rejected before repo access / thread launch
        async with sf() as db:
            s_q = await svc.create_session(db, user_id=uid, project_id=pid, selected_agents=["security_auditor"])
            s_q_id = s_q.id
            with pytest.raises(ExecutionError) as e_q:
                await svc.execute_claimed_session(db, user_id=uid, session_id=s_q_id, worker_id="w-any")
            assert e_q.value.code == "STALE_WORKER_CONFLICT"

            # 2. Terminal (cancelled) session rejected before repo access / thread launch
            c_q = await svc.request_cancel(db, user_id=uid, session_id=s_q_id)
            assert c_q.status == AuditSessionStatus.CANCELLED.value
            with pytest.raises(ExecutionError) as e_term:
                await svc.execute_claimed_session(db, user_id=uid, session_id=s_q_id, worker_id="w-any")
            assert e_term.value.code == "STALE_WORKER_CONFLICT"

        # 3. Wrong worker, missing lease, and expired lease all rejected pre-execution
        async with sf() as db:
            s_run = await svc.create_session(db, user_id=uid, project_id=pid, selected_agents=["security_auditor"])
            s_run_id = s_run.id
            _, w1 = await svc.claim_session(db, user_id=uid, session_id=s_run_id, worker_id="w-real", lease_seconds=300)

            with pytest.raises(ExecutionError) as e_wrong:
                await svc.execute_claimed_session(db, user_id=uid, session_id=s_run_id, worker_id="w-impostor")
            assert e_wrong.value.code == "STALE_WORKER_CONFLICT"

            # Missing lease_expires_at
            await db.execute(
                update(AuditSession).execution_options(synchronize_session=False)
                .where(AuditSession.id == s_run_id)
                .values(lease_expires_at=None)
            )
            await db.commit()
            with pytest.raises(ExecutionError) as e_nolease:
                await svc.execute_claimed_session(db, user_id=uid, session_id=s_run_id, worker_id=w1)
            assert e_nolease.value.code == "STALE_WORKER_CONFLICT"

            # Expired lease_expires_at
            past = datetime.now(timezone.utc) - timedelta(seconds=60)
            await db.execute(
                update(AuditSession).execution_options(synchronize_session=False)
                .where(AuditSession.id == s_run_id)
                .values(lease_expires_at=past)
            )
            await db.commit()
            with pytest.raises(ExecutionError) as e_exp:
                await svc.execute_claimed_session(db, user_id=uid, session_id=s_run_id, worker_id=w1)
            assert e_exp.value.code == "STALE_WORKER_CONFLICT"

        assert worker_thread_calls == 0
    finally:
        await engine.dispose()


def test_b21_rev02_real_concurrent_reclaim_and_cancel_races(tmp_path: Path):
    asyncio.run(_impl_test_b21_rev02_real_concurrent_reclaim_and_cancel_races(tmp_path))


async def _impl_test_b21_rev02_real_concurrent_reclaim_and_cancel_races(tmp_path: Path):
    engine, sf, _ = await _create_migrated_sessionmaker(tmp_path, "b21_rev02.db")
    svc = AuditExecutionService()
    pers = AuditPersistenceService()
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "main.py").write_text("print('hi')\n", encoding="utf-8")

    try:
        uid, pid = str(uuid.uuid4()), str(uuid.uuid4())
        async with sf() as db:
            db.add(User(id=uid, email="rev02@nexus.local", display_name="Rev02"))
            await db.flush()
            db.add(EngineeringProject(id=pid, user_id=uid, name="Rev02Proj", root_path=str(repo_dir)))
            await db.commit()

        # --- Test A: Two workers racing reclaim_expired_session() on separate AsyncSessions ---
        t_past = datetime.now(timezone.utc) - timedelta(seconds=120)
        async with sf() as db:
            s_a = await svc.create_session(db, user_id=uid, project_id=pid, selected_agents=["security_auditor"])
            s_a_id = s_a.id
            await svc.claim_session(db, user_id=uid, session_id=s_a_id, worker_id="w-expired", lease_seconds=30, now=t_past)

        gate_a = asyncio.Event()

        async def _race_reclaim(wid: str):
            async with sf() as db_sess:
                await gate_a.wait()
                return await svc.reclaim_expired_session(
                    db_sess, user_id=uid, session_id=s_a_id, worker_id=wid, lease_seconds=300
                )

        t1 = asyncio.create_task(_race_reclaim("w-racer-1"))
        t2 = asyncio.create_task(_race_reclaim("w-racer-2"))
        await asyncio.sleep(0)
        gate_a.set()
        outcomes_a = await asyncio.gather(t1, t2, return_exceptions=True)

        winners = [o for o in outcomes_a if isinstance(o, tuple)]
        losers = [o for o in outcomes_a if isinstance(o, ExecutionError)]
        assert len(winners) == 1
        assert len(losers) == 1
        assert losers[0].code == "SESSION_NOT_RECLAIMABLE"

        winner_sess, winner_wid = winners[0]
        loser_wid = "w-racer-2" if winner_wid == "w-racer-1" else "w-racer-1"
        assert winner_sess.attempt_count == 2
        assert winner_sess.attempt_count <= MAX_EXECUTION_ATTEMPTS
        assert winner_sess.worker_id == winner_wid

        # Losing worker cannot execute or persist work
        async with sf() as db:
            with pytest.raises(ExecutionError) as e_lose_exec:
                await svc.execute_claimed_session(db, user_id=uid, session_id=s_a_id, worker_id=loser_wid)
            assert e_lose_exec.value.code == "STALE_WORKER_CONFLICT"

            with pytest.raises(PersistenceError) as e_lose_pers:
                await pers.persist_run_results(
                    db,
                    session_id=s_a_id,
                    project_id=pid,
                    user_id=uid,
                    snapshot_id=VALID_SNAPSHOT_ID,
                    results={
                        "security_auditor": AgentRunResult(
                            agent_id="security_auditor",
                            status="completed",
                            source_revision=VALID_SNAPSHOT_ID,
                            findings=[],
                        )
                    },
                    expected_worker_id=loser_wid,
                )
            assert e_lose_pers.value.code == "STALE_WORKER_CONFLICT"

            # Finalize s_a cleanly via winner so dedup slot is released
            done_a = await svc.execute_claimed_session(db, user_id=uid, session_id=s_a_id, worker_id=winner_wid)
            assert done_a.status == AuditSessionStatus.COMPLETED.value

        # --- Test B1: Concurrent request_cancel() vs reclaim_expired_session() on separate sessions ---
        async with sf() as db:
            s_b1 = await svc.create_session(db, user_id=uid, project_id=pid, selected_agents=["security_auditor"])
            s_b1_id = s_b1.id
            await svc.claim_session(db, user_id=uid, session_id=s_b1_id, worker_id="w-old-b1", lease_seconds=30, now=t_past)

        gate_b1 = asyncio.Event()

        async def _do_cancel():
            async with sf() as db_c:
                await gate_b1.wait()
                return await svc.request_cancel(db_c, user_id=uid, session_id=s_b1_id)

        async def _do_reclaim():
            async with sf() as db_r:
                await gate_b1.wait()
                return await svc.reclaim_expired_session(
                    db_r, user_id=uid, session_id=s_b1_id, worker_id="w-new-b1", lease_seconds=300
                )

        tc = asyncio.create_task(_do_cancel())
        tr = asyncio.create_task(_do_reclaim())
        await asyncio.sleep(0)
        gate_b1.set()
        res_cancel, res_reclaim = await asyncio.gather(tc, tr, return_exceptions=True)

        assert isinstance(res_cancel, AuditSession)
        async with sf() as db:
            final_b1 = (
                await db.execute(select(AuditSession).execution_options(populate_existing=True).where(AuditSession.id == s_b1_id))
            ).scalar_one()
            # Cancellation request is NEVER silently discarded regardless of who won the race
            assert final_b1.cancel_requested_at is not None
            if isinstance(res_reclaim, ExecutionError):
                assert res_reclaim.code == "SESSION_NOT_RECLAIMABLE"
                assert final_b1.attempt_count == 1
                assert final_b1.worker_id == "w-old-b1"
                fin_b1 = await svc.finalize_expired_cancelled_session(db, user_id=uid, session_id=s_b1_id)
                assert fin_b1.status == AuditSessionStatus.CANCELLED.value
            else:
                assert isinstance(res_reclaim, tuple)
                assert final_b1.attempt_count == 2
                assert final_b1.worker_id == "w-new-b1"
                fin_b1 = await svc.finalize_cancelled(db, user_id=uid, session_id=s_b1_id, expected_worker_id="w-new-b1")
                assert fin_b1.status == AuditSessionStatus.CANCELLED.value

        # --- Test B2: Concurrent finalize_expired_cancelled_session() vs reclaim_expired_session() ---
        async with sf() as db:
            s_b2 = await svc.create_session(db, user_id=uid, project_id=pid, selected_agents=["security_auditor"])
            s_b2_id = s_b2.id
            await svc.claim_session(db, user_id=uid, session_id=s_b2_id, worker_id="w-old-b2", lease_seconds=30, now=t_past)
            await svc.request_cancel(db, user_id=uid, session_id=s_b2_id)

        gate_b2 = asyncio.Event()

        async def _do_fin_exp_cancel():
            async with sf() as db_f:
                await gate_b2.wait()
                return await svc.finalize_expired_cancelled_session(db_f, user_id=uid, session_id=s_b2_id)

        async def _do_reclaim_b2():
            async with sf() as db_r:
                await gate_b2.wait()
                return await svc.reclaim_expired_session(
                    db_r, user_id=uid, session_id=s_b2_id, worker_id="w-new-b2", lease_seconds=300
                )

        tf = asyncio.create_task(_do_fin_exp_cancel())
        tr2 = asyncio.create_task(_do_reclaim_b2())
        await asyncio.sleep(0)
        gate_b2.set()
        out_fin, out_rec2 = await asyncio.gather(tf, tr2, return_exceptions=True)

        assert isinstance(out_fin, AuditSession)
        assert out_fin.status == AuditSessionStatus.CANCELLED.value
        assert isinstance(out_rec2, ExecutionError)
        assert out_rec2.code == "SESSION_NOT_RECLAIMABLE"
    finally:
        await engine.dispose()


def test_b21_rev03_request_cancel_terminal_race_and_idempotency(tmp_path: Path):
    asyncio.run(_impl_test_b21_rev03_request_cancel_terminal_race_and_idempotency(tmp_path))


async def _impl_test_b21_rev03_request_cancel_terminal_race_and_idempotency(tmp_path: Path):
    engine, sf, _ = await _create_migrated_sessionmaker(tmp_path, "b21_rev03.db")
    svc = AuditExecutionService()
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "main.py").write_text("x = 1\n", encoding="utf-8")

    try:
        uid, pid = str(uuid.uuid4()), str(uuid.uuid4())
        async with sf() as db:
            db.add(User(id=uid, email="rev03@nexus.local", display_name="Rev03"))
            await db.flush()
            db.add(EngineeringProject(id=pid, user_id=uid, name="Rev03Proj", root_path=str(repo_dir)))
            await db.commit()

        # 1. Worker completes between request_cancel()'s initial SELECT and conditional UPDATE
        async with sf() as db:
            s_race = await svc.create_session(db, user_id=uid, project_id=pid, selected_agents=["security_auditor"])
            s_race_id = s_race.id
            _, w1 = await svc.claim_session(db, user_id=uid, session_id=s_race_id, worker_id="w-fast")

        async with sf() as db_cancel:
            orig_execute = db_cancel.execute
            interleaved = False

            async def _racing_execute(stmt, *args, **kwargs):
                nonlocal interleaved
                res = await orig_execute(stmt, *args, **kwargs)
                if not interleaved:
                    interleaved = True
                    # Complete the session in a separate DB session before the conditional UPDATE runs
                    async with sf() as db_worker:
                        await svc.execute_claimed_session(db_worker, user_id=uid, session_id=s_race_id, worker_id=w1)
                return res

            db_cancel.execute = _racing_execute  # type: ignore[method-assign]
            with pytest.raises(ExecutionError) as e_term:
                await svc.request_cancel(db_cancel, user_id=uid, session_id=s_race_id)
            assert e_term.value.code == "SESSION_ALREADY_TERMINAL"

        async with sf() as db:
            persisted = (await db.execute(select(AuditSession).where(AuditSession.id == s_race_id))).scalar_one()
            assert persisted.status == AuditSessionStatus.COMPLETED.value

        # 2. Idempotent repeat request_cancel() on a running session with cancel_requested_at returns normally
        async with sf() as db:
            s_idem = await svc.create_session(db, user_id=uid, project_id=pid, selected_agents=["security_auditor"])
            s_idem_id = s_idem.id
            await svc.claim_session(db, user_id=uid, session_id=s_idem_id, worker_id="w-idem")
            first = await svc.request_cancel(db, user_id=uid, session_id=s_idem_id)
            second = await svc.request_cancel(db, user_id=uid, session_id=s_idem_id)
            assert first.cancel_requested_at is not None
            assert second.status == AuditSessionStatus.RUNNING.value
            assert second.cancel_requested_at is not None
    finally:
        await engine.dispose()


def test_b21_rev04_and_rev05_error_fencing_and_real_sqlite_integrity_error(tmp_path: Path, monkeypatch):
    asyncio.run(_impl_test_b21_rev04_and_rev05_error_fencing_and_real_sqlite_integrity_error(tmp_path, monkeypatch))


async def _impl_test_b21_rev04_and_rev05_error_fencing_and_real_sqlite_integrity_error(tmp_path: Path, monkeypatch):
    engine, sf, db_path = await _create_migrated_sessionmaker(tmp_path, "b21_rev04.db")
    svc = AuditExecutionService()
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "main.py").write_text("x = 1\n", encoding="utf-8")

    try:
        uid, pid = str(uuid.uuid4()), str(uuid.uuid4())
        async with sf() as db:
            db.add(User(id=uid, email="rev04@nexus.local", display_name="Rev04"))
            await db.flush()
            db.add(EngineeringProject(id=pid, user_id=uid, name="Rev04Proj", root_path=str(repo_dir)))
            await db.commit()

        # 1. RepoAccessError racing with a valid-lease cancellation request -> finalizes cancelled
        async with sf() as db:
            s1 = await svc.create_session(db, user_id=uid, project_id=pid, selected_agents=["security_auditor"])
            s1_id = s1.id
            _, w1 = await svc.claim_session(db, user_id=uid, session_id=s1_id, worker_id="w-err-1", lease_seconds=300)

        def _repo_err_after_cancel(**kwargs):
            conn = sqlite3.connect(db_path)
            conn.execute(
                "UPDATE audit_sessions SET cancel_requested_at = ? WHERE id = ?",
                (datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f"), s1_id),
            )
            conn.commit()
            conn.close()
            raise RepoAccessError("REPO_READ_DENIED", "sensitive /secret/path failure")

        monkeypatch.setattr(execution_mod, "_run_agents_in_worker_thread", _repo_err_after_cancel)
        async with sf() as db:
            res1 = await svc.execute_claimed_session(db, user_id=uid, session_id=s1_id, worker_id=w1)
            assert res1.status == AuditSessionStatus.CANCELLED.value

        # 2. Unexpected execution failure after lease expiry -> STALE_WORKER_CONFLICT, does not mark failed
        async with sf() as db:
            s2 = await svc.create_session(db, user_id=uid, project_id=pid, selected_agents=["security_auditor"])
            s2_id = s2.id
            _, w2 = await svc.claim_session(db, user_id=uid, session_id=s2_id, worker_id="w-err-2", lease_seconds=300)

        def _boom_after_lease_expiry(**kwargs):
            conn = sqlite3.connect(db_path)
            past_iso = (datetime.now(timezone.utc) - timedelta(seconds=60)).strftime("%Y-%m-%d %H:%M:%S.%f")
            conn.execute("UPDATE audit_sessions SET lease_expires_at = ? WHERE id = ?", (past_iso, s2_id))
            conn.commit()
            conn.close()
            raise RuntimeError("SECRET_TOKEN_SHOULD_NOT_LEAK")

        monkeypatch.setattr(execution_mod, "_run_agents_in_worker_thread", _boom_after_lease_expiry)
        async with sf() as db:
            with pytest.raises(ExecutionError) as e_exp_boom:
                await svc.execute_claimed_session(db, user_id=uid, session_id=s2_id, worker_id=w2)
            assert e_exp_boom.value.code == "STALE_WORKER_CONFLICT"
            assert "SECRET_TOKEN" not in str(e_exp_boom.value)

            still_running = (await db.execute(select(AuditSession).where(AuditSession.id == s2_id))).scalar_one()
            assert still_running.status == AuditSessionStatus.RUNNING.value

            # Clean up s2 so dedup slot is free
            await db.execute(
                update(AuditSession).execution_options(synchronize_session=False)
                .where(AuditSession.id == s2_id)
                .values(attempt_count=MAX_EXECUTION_ATTEMPTS)
            )
            await db.commit()
            await svc.expire_stale_session(db, user_id=uid, session_id=s2_id)

        # 3. Stale worker attempting to mark failed after another actor completed the session
        async with sf() as db:
            s3 = await svc.create_session(db, user_id=uid, project_id=pid, selected_agents=["security_auditor"])
            s3_id = s3.id
            _, w3 = await svc.claim_session(db, user_id=uid, session_id=s3_id, worker_id="w-err-3", lease_seconds=300)

        def _boom_after_completed(**kwargs):
            conn = sqlite3.connect(db_path)
            conn.execute(
                "UPDATE audit_sessions SET status = 'completed', completed_at = ? WHERE id = ?",
                (datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f"), s3_id),
            )
            conn.commit()
            conn.close()
            raise RuntimeError("late worker crash")

        monkeypatch.setattr(execution_mod, "_run_agents_in_worker_thread", _boom_after_completed)
        async with sf() as db:
            with pytest.raises(ExecutionError) as e_comp_boom:
                await svc.execute_claimed_session(db, user_id=uid, session_id=s3_id, worker_id=w3)
            assert e_comp_boom.value.code == "STALE_WORKER_CONFLICT"
            persisted_s3 = (await db.execute(select(AuditSession).where(AuditSession.id == s3_id))).scalar_one()
            assert persisted_s3.status == AuditSessionStatus.COMPLETED.value

        # 4. B21-REV-05: Genuine SQLite NOT NULL constraint violation -> SESSION_INTEGRITY_ERROR (not ACTIVE_AUDIT_EXISTS)
        monkeypatch.setattr(execution_mod, "compute_session_dedup_key", lambda **kwargs: None)
        async with sf() as db:
            with pytest.raises(ExecutionError) as e_real_int:
                await svc.create_session(db, user_id=uid, project_id=pid, selected_agents=["code_review"])
            assert e_real_int.value.code == "SESSION_INTEGRITY_ERROR"
            assert "NOT NULL" not in str(e_real_int.value)
            assert "dedup_key" not in str(e_real_int.value)
    finally:
        await engine.dispose()
