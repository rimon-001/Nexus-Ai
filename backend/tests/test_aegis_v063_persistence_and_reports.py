"""NEXUS AI v0.6.3 Stage B1 tests: migration 0007, persistence boundary, redaction, ownership, and status history."""
import asyncio
from datetime import datetime, timezone
import os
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
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    prev = os.environ.get("ALEMBIC_DATABASE_URL")
    os.environ["ALEMBIC_DATABASE_URL"] = f"sqlite+aiosqlite:///{db_path}"
    try:
        if action == "upgrade":
            command.upgrade(cfg, revision)
        elif action == "downgrade":
            command.downgrade(cfg, revision)
        else:
            raise ValueError(f"Unsupported alembic action: {action}")
    finally:
        if prev is None:
            os.environ.pop("ALEMBIC_DATABASE_URL", None)
        else:
            os.environ["ALEMBIC_DATABASE_URL"] = prev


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
