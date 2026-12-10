"""NEXUS AI v0.6.3 Stage B2.2.1 tests: deterministic audit report builder, service, pagination, and security."""
import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace
import uuid

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.aegis.agents.base import AgentDiagnostic, AgentRunResult, FindingCandidate
from app.aegis.persistence import AuditPersistenceService
from app.aegis.redactor import RedactionError
import app.aegis.reporting as reporting_mod
from app.aegis.reporting import (
    AuditReportBuilder,
    AuditReportInputs,
    AuditReportService,
    MAX_PAGE_LIMIT,
    REPORT_SCHEMA_VERSION,
    ReportingError,
)
from app.db.models.aegis import (
    AuditDiagnosticRecord,
    AuditFinding,
    AuditSession,
    EngineeringProject,
)
from app.db.models.identity import User
from app.schemas.aegis import (
    AccessMode,
    AnalysisMode,
    AuditBudgetConfig,
    AuditReportResponse,
    AuditSessionStatus,
    DiagnosticSeverity,
    FindingClassification,
    FindingSeverity,
    FindingStatus,
    FindingVerificationStatus,
    ReportCompletenessStatus,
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


async def _create_migrated_sessionmaker(tmp_path: Path, name: str):
    db_path = tmp_path / name
    await asyncio.to_thread(_run_alembic, db_path, "upgrade", "head")
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", future=True)
    sf = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    return engine, sf, db_path


def _seed_finding(
    *,
    session_id: str,
    project_id: str,
    user_id: str,
    agent_name: str = "security_auditor",
    rule_id: str = "SEC-001",
    fingerprint: str | None = None,
    severity: str = FindingSeverity.HIGH.value,
    classification: str = FindingClassification.CONFIRMED_VULNERABILITY.value,
    verification_status: str = FindingVerificationStatus.DETERMINISTIC_VERIFIED.value,
    finding_status: str = FindingStatus.OPEN.value,
    file_path: str = "app/main.py",
    line_start: int | None = 10,
    title: str = "Unsafe eval call",
    description: str = "Dynamic eval executes untrusted input.",
    evidence_snippet: str | None = "eval(user_input)",
    remediation: str = "Replace eval with ast.literal_eval.",
    false_positive_reason: str | None = None,
) -> AuditFinding:
    now = datetime.now(timezone.utc)
    return AuditFinding(
        id=str(uuid.uuid4()),
        session_id=session_id,
        project_id=project_id,
        user_id=user_id,
        agent_name=agent_name,
        category="security",
        rule_id=rule_id,
        rule_version="1.0.0",
        fingerprint=fingerprint or uuid.uuid4().hex + uuid.uuid4().hex,
        classification=classification,
        severity=severity,
        confidence=0.9,
        verification_status=verification_status,
        source_revision=VALID_SNAPSHOT_ID,
        file_path=file_path,
        line_start=line_start,
        line_end=line_start,
        title=title,
        description=description,
        evidence_snippet=evidence_snippet,
        remediation=remediation,
        related_finding_ids_json=[],
        finding_status=finding_status,
        false_positive_reason=false_positive_reason,
        first_seen_at=now,
        last_seen_at=now,
        created_at=now,
        updated_at=now,
    )


def _seed_diagnostic(
    *,
    session_id: str,
    project_id: str,
    user_id: str,
    agent_id: str = "security_auditor",
    severity: str = DiagnosticSeverity.WARNING.value,
    code: str = "FILE_SKIPPED",
    message: str = "Skipped oversized binary file.",
    source_path: str | None = "assets/blob.bin",
) -> AuditDiagnosticRecord:
    return AuditDiagnosticRecord(
        id=str(uuid.uuid4()),
        session_id=session_id,
        project_id=project_id,
        user_id=user_id,
        agent_id=agent_id,
        diagnostic_severity=severity,
        diagnostic_code=code,
        safe_message=message,
        source_path=source_path,
        created_at=datetime.now(timezone.utc),
    )


def test_b221_completed_partial_failed_cancelled_timed_out_and_active_rejection(tmp_path: Path):
    asyncio.run(_impl_test_statuses(tmp_path))


async def _impl_test_statuses(tmp_path: Path):
    engine, sf, _ = await _create_migrated_sessionmaker(tmp_path, "b221_statuses.db")
    svc = AuditReportService()
    secret_root = str(tmp_path / "private_local_repo_root_should_never_leak")

    try:
        uid, pid = str(uuid.uuid4()), str(uuid.uuid4())
        async with sf() as db:
            db.add(User(id=uid, email="rep1@nexus.local", display_name="Rep1"))
            await db.flush()
            db.add(EngineeringProject(id=pid, user_id=uid, name="CoreRepo", root_path=secret_root))
            await db.commit()

        # 1. Completed audit report with multi-severity, verification-status, diagnostics, and no root_path leak
        s_comp = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        async with sf() as db:
            db.add(
                AuditSession(
                    id=s_comp,
                    project_id=pid,
                    user_id=uid,
                    analysis_mode=AnalysisMode.DETERMINISTIC_LOCAL.value,
                    source_revision="a879b343fb08c31e1f9985e82bb55943ba085dc1",
                    snapshot_id=VALID_SNAPSHOT_ID,
                    selected_agents_json=["security_auditor", "code_review"],
                    audit_config_json=AuditBudgetConfig().model_dump(),
                    status=AuditSessionStatus.COMPLETED.value,
                    dedup_key="dk-comp",
                    attempt_count=1,
                    agent_statuses_json={"security_auditor": "completed", "code_review": "completed"},
                    files_scanned=12,
                    bytes_scanned=4096,
                    findings_count=3,
                    started_at=now - timedelta(seconds=5),
                    completed_at=now,
                )
            )
            await db.flush()
            db.add_all(
                [
                    _seed_finding(
                        session_id=s_comp,
                        project_id=pid,
                        user_id=uid,
                        severity=FindingSeverity.LOW.value,
                        classification=FindingClassification.INFORMATIONAL.value,
                        verification_status=FindingVerificationStatus.HEURISTIC_UNVERIFIED.value,
                        file_path="z.py",
                        line_start=50,
                        agent_name="code_review",
                    ),
                    _seed_finding(
                        session_id=s_comp,
                        project_id=pid,
                        user_id=uid,
                        severity=FindingSeverity.CRITICAL.value,
                        classification=FindingClassification.CONFIRMED_VULNERABILITY.value,
                        verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED.value,
                        file_path="a.py",
                        line_start=5,
                        agent_name="security_auditor",
                    ),
                    _seed_finding(
                        session_id=s_comp,
                        project_id=pid,
                        user_id=uid,
                        severity=FindingSeverity.HIGH.value,
                        classification=FindingClassification.PROBABLE_ISSUE.value,
                        verification_status=FindingVerificationStatus.AI_INFERRED.value,
                        finding_status=FindingStatus.TRIAGED.value,
                        file_path="b.py",
                        line_start=20,
                        agent_name="security_auditor",
                    ),
                    _seed_diagnostic(
                        session_id=s_comp,
                        project_id=pid,
                        user_id=uid,
                        agent_id="code_review",
                        severity=DiagnosticSeverity.INFO.value,
                        code="REPOSITORY_CHANGED_DURING_ANALYSIS",
                        message="Repo drifted slightly.",
                    ),
                    _seed_diagnostic(
                        session_id=s_comp,
                        project_id=pid,
                        user_id=uid,
                        agent_id="security_auditor",
                        severity=DiagnosticSeverity.WARNING.value,
                        code="FILE_SKIPPED",
                        message="Skipped binary.",
                    ),
                ]
            )
            await db.commit()

        fixed_gen = datetime(2026, 12, 10, 0, 0, 0, tzinfo=timezone.utc)
        async with sf() as db:
            rep1 = await svc.generate_report(db, user_id=uid, session_id=s_comp, generated_at=fixed_gen)
            rep2 = await svc.generate_report(db, user_id=uid, session_id=s_comp, generated_at=fixed_gen)

        assert rep1.report_schema_version == REPORT_SCHEMA_VERSION
        assert rep1.completeness_status == ReportCompletenessStatus.COMPLETE
        assert rep1.scan_coverage.files_scanned == 12
        assert rep1.scan_coverage.total_findings == 3
        assert rep1.scan_coverage.total_diagnostics == 2
        assert rep1.summary.severity_counts["critical"] == 1
        assert rep1.summary.severity_counts["high"] == 1
        assert rep1.summary.severity_counts["low"] == 1
        assert rep1.summary.verified_findings_count == 1
        assert rep1.summary.unverified_observations_count == 2
        assert rep1.summary.diagnostic_severity_counts["warning"] == 1
        assert rep1.summary.diagnostic_severity_counts["info"] == 1
        assert [f.severity for f in rep1.findings.items] == [
            FindingSeverity.CRITICAL,
            FindingSeverity.HIGH,
            FindingSeverity.LOW,
        ]
        assert [d.diagnostic_severity for d in rep1.diagnostics.items] == [
            DiagnosticSeverity.WARNING,
            DiagnosticSeverity.INFO,
        ]
        # Deterministic byte-for-byte output
        assert rep1.model_dump_json() == rep2.model_dump_json()
        # No root_path leakage anywhere in JSON
        assert secret_root not in rep1.model_dump_json()
        assert "root_path" not in rep1.project.model_dump()

        # 2. Empty findings on completed session
        s_empty = str(uuid.uuid4())
        async with sf() as db:
            db.add(
                AuditSession(
                    id=s_empty,
                    project_id=pid,
                    user_id=uid,
                    selected_agents_json=["security_auditor"],
                    status=AuditSessionStatus.COMPLETED.value,
                    dedup_key="dk-empty",
                    agent_statuses_json={"security_auditor": "completed"},
                )
            )
            await db.commit()
            rep_empty = await svc.generate_report(db, user_id=uid, session_id=s_empty)
            assert rep_empty.findings.items == []
            assert rep_empty.findings.total == 0
            assert rep_empty.findings.has_more is False
            assert rep_empty.summary.verified_findings_count == 0

        # 3. Partially completed report includes explicit partial & agent limitations
        s_partial = str(uuid.uuid4())
        async with sf() as db:
            db.add(
                AuditSession(
                    id=s_partial,
                    project_id=pid,
                    user_id=uid,
                    selected_agents_json=["security_auditor", "code_review"],
                    status=AuditSessionStatus.PARTIALLY_COMPLETED.value,
                    dedup_key="dk-part",
                    agent_statuses_json={"security_auditor": "completed", "code_review": "failed"},
                )
            )
            await db.commit()
            rep_part = await svc.generate_report(db, user_id=uid, session_id=s_partial)
            assert rep_part.completeness_status == ReportCompletenessStatus.PARTIAL
            codes = {lim.code for lim in rep_part.limitations}
            assert "PARTIAL_AUDIT_COVERAGE" in codes
            assert "AGENT_INCOMPLETE" in codes

        # 4. Failed, cancelled, and timed_out sessions produce incomplete status reports without inventing data
        for st, expected_code in [
            (AuditSessionStatus.FAILED, "AUDIT_FAILED"),
            (AuditSessionStatus.CANCELLED, "AUDIT_CANCELLED"),
            (AuditSessionStatus.TIMED_OUT, "AUDIT_TIMED_OUT"),
        ]:
            sid = str(uuid.uuid4())
            async with sf() as db:
                db.add(
                    AuditSession(
                        id=sid,
                        project_id=pid,
                        user_id=uid,
                        selected_agents_json=["security_auditor"],
                        status=st.value,
                        dedup_key=f"dk-{st.value}",
                        error_code=f"ERR_{st.value.upper()}",
                    )
                )
                await db.commit()
                rep_inc = await svc.generate_report(db, user_id=uid, session_id=sid)
                assert rep_inc.status == st
                assert rep_inc.completeness_status == ReportCompletenessStatus.INCOMPLETE
                assert rep_inc.findings.items == []
                assert rep_inc.diagnostics.items == []
                assert expected_code in {lim.code for lim in rep_inc.limitations}

        # 5. Queued and running sessions fail closed with SESSION_NOT_TERMINAL (409)
        for active_st in (AuditSessionStatus.QUEUED, AuditSessionStatus.RUNNING):
            sid = str(uuid.uuid4())
            async with sf() as db:
                db.add(
                    AuditSession(
                        id=sid,
                        project_id=pid,
                        user_id=uid,
                        selected_agents_json=["security_auditor"],
                        status=active_st.value,
                        dedup_key=f"dk-{active_st.value}",
                    )
                )
                await db.commit()
                with pytest.raises(ReportingError) as exc_info:
                    await svc.generate_report(db, user_id=uid, session_id=sid)
                assert exc_info.value.code == "SESSION_NOT_TERMINAL"
                assert exc_info.value.http_status == 409
    finally:
        await engine.dispose()


def test_b221_pagination_boundaries_and_filtering(tmp_path: Path):
    asyncio.run(_impl_test_pagination(tmp_path))


async def _impl_test_pagination(tmp_path: Path):
    engine, sf, _ = await _create_migrated_sessionmaker(tmp_path, "b221_page.db")
    svc = AuditReportService()

    try:
        uid, pid, sid = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
        async with sf() as db:
            db.add(User(id=uid, email="page@nexus.local", display_name="Page"))
            await db.flush()
            db.add(EngineeringProject(id=pid, user_id=uid, name="PageProj", root_path=str(tmp_path)))
            await db.flush()
            db.add(
                AuditSession(
                    id=sid,
                    project_id=pid,
                    user_id=uid,
                    selected_agents_json=["security_auditor"],
                    status=AuditSessionStatus.COMPLETED.value,
                    dedup_key="dk-page",
                    agent_statuses_json={"security_auditor": "completed"},
                )
            )
            await db.flush()
            for i in range(5):
                db.add(
                    _seed_finding(
                        session_id=sid,
                        project_id=pid,
                        user_id=uid,
                        file_path=f"file_{i:02d}.py",
                        line_start=i + 1,
                        severity=FindingSeverity.HIGH.value if i < 3 else FindingSeverity.LOW.value,
                    )
                )
            for i in range(4):
                db.add(
                    _seed_diagnostic(
                        session_id=sid,
                        project_id=pid,
                        user_id=uid,
                        code=f"DIAG_{i:02d}",
                        severity=DiagnosticSeverity.ERROR.value if i == 0 else DiagnosticSeverity.WARNING.value,
                    )
                )
            await db.commit()

        async with sf() as db:
            # Findings pagination across pages
            p1 = await svc.generate_report(db, user_id=uid, session_id=sid, findings_limit=2, findings_offset=0)
            p2 = await svc.generate_report(db, user_id=uid, session_id=sid, findings_limit=2, findings_offset=2)
            p3 = await svc.generate_report(db, user_id=uid, session_id=sid, findings_limit=2, findings_offset=4)
            p4 = await svc.generate_report(db, user_id=uid, session_id=sid, findings_limit=2, findings_offset=10)

            assert len(p1.findings.items) == 2 and p1.findings.has_more is True and p1.findings.total == 5
            assert len(p2.findings.items) == 2 and p2.findings.has_more is True
            assert len(p3.findings.items) == 1 and p3.findings.has_more is False
            assert len(p4.findings.items) == 0 and p4.findings.has_more is False
            # Aggregates still reflect full unfiltered session totals
            assert p1.scan_coverage.total_findings == 5
            assert p1.summary.severity_counts["high"] == 3
            assert p1.summary.severity_counts["low"] == 2

            # Diagnostics pagination
            d1 = await svc.generate_report(db, user_id=uid, session_id=sid, diagnostics_limit=2, diagnostics_offset=0)
            d2 = await svc.generate_report(db, user_id=uid, session_id=sid, diagnostics_limit=2, diagnostics_offset=2)
            assert len(d1.diagnostics.items) == 2 and d1.diagnostics.has_more is True and d1.diagnostics.total == 4
            assert len(d2.diagnostics.items) == 2 and d2.diagnostics.has_more is False
            assert d1.diagnostics.items[0].diagnostic_severity == DiagnosticSeverity.ERROR

            # Pagination boundary validation
            for bad_kwargs in [
                {"findings_limit": 0},
                {"findings_limit": MAX_PAGE_LIMIT + 1},
                {"findings_offset": -1},
                {"diagnostics_limit": 0},
                {"diagnostics_limit": MAX_PAGE_LIMIT + 1},
                {"diagnostics_offset": -1},
            ]:
                with pytest.raises(ReportingError) as exc_info:
                    await svc.generate_report(db, user_id=uid, session_id=sid, **bad_kwargs)
                assert exc_info.value.code == "INVALID_PAGINATION"
                assert exc_info.value.http_status == 400
    finally:
        await engine.dispose()


def test_b221_malformed_data_redaction_and_ownership_isolation(tmp_path: Path, monkeypatch):
    asyncio.run(_impl_test_security_and_malformed(tmp_path, monkeypatch))


async def _impl_test_security_and_malformed(tmp_path: Path, monkeypatch):
    engine, sf, db_path = await _create_migrated_sessionmaker(tmp_path, "b221_sec.db")
    svc = AuditReportService()

    try:
        u1, u2 = str(uuid.uuid4()), str(uuid.uuid4())
        p1, p2 = str(uuid.uuid4()), str(uuid.uuid4())
        s_u1 = str(uuid.uuid4())
        async with sf() as db:
            db.add_all(
                [
                    User(id=u1, email="u1@nexus.local", display_name="U1"),
                    User(id=u2, email="u2@nexus.local", display_name="U2"),
                ]
            )
            await db.flush()
            db.add_all(
                [
                    EngineeringProject(id=p1, user_id=u1, name="U1Proj", root_path=str(tmp_path)),
                    EngineeringProject(id=p2, user_id=u2, name="U2Proj", root_path=str(tmp_path)),
                ]
            )
            await db.flush()
            db.add(
                AuditSession(
                    id=s_u1,
                    project_id=p1,
                    user_id=u1,
                    selected_agents_json=["security_auditor"],
                    status=AuditSessionStatus.COMPLETED.value,
                    dedup_key="dk-u1",
                    agent_statuses_json={"security_auditor": "completed"},
                )
            )
            await db.flush()
            # Inject an unredacted secret directly into DB to verify defensive redaction on read
            db.add(
                _seed_finding(
                    session_id=s_u1,
                    project_id=p1,
                    user_id=u1,
                    evidence_snippet="AWS_SECRET = 'ghp_1234567890abcdef1234567890abcdef1234'",
                    title="Hardcoded token ghp_1234567890abcdef1234567890abcdef1234",
                )
            )
            await db.commit()

        # 1. Cross-user access returns sanitized 404 (identical to missing session)
        async with sf() as db:
            with pytest.raises(ReportingError) as e_cross:
                await svc.generate_report(db, user_id=u2, session_id=s_u1)
            assert e_cross.value.code == "SESSION_NOT_FOUND"
            assert e_cross.value.http_status == 404

            with pytest.raises(ReportingError) as e_miss:
                await svc.generate_report(db, user_id=u2, session_id=str(uuid.uuid4()))
            assert e_miss.value.code == e_cross.value.code
            assert str(e_miss.value) == str(e_cross.value)

        # 2. Cross-project ownership mismatch fails closed
        s_mismatch = str(uuid.uuid4())
        conn = sqlite3.connect(db_path)
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
        conn.execute(
            "INSERT INTO audit_sessions (id, project_id, user_id, analysis_mode, selected_agents_json, audit_config_json, status, dedup_key, attempt_count, agent_statuses_json, files_scanned, bytes_scanned, findings_count, summary_json, created_at, updated_at) "
            "VALUES (?, ?, ?, 'deterministic_local', '[]', '{}', 'completed', 'dk-mis', 1, '{}', 0, 0, 0, '{}', ?, ?)",
            (s_mismatch, p2, u1, now_iso, now_iso),
        )
        conn.commit()
        conn.close()
        async with sf() as db:
            with pytest.raises(ReportingError) as e_mis:
                await svc.generate_report(db, user_id=u1, session_id=s_mismatch)
            assert e_mis.value.code == "SESSION_NOT_FOUND"
            assert e_mis.value.http_status == 404

        # 3. Defensive redaction scrubs secrets injected directly into DB
        async with sf() as db:
            rep = await svc.generate_report(db, user_id=u1, session_id=s_u1)
            dumped = rep.model_dump_json()
            assert "ghp_1234567890abcdef1234567890abcdef1234" not in dumped
            assert "[REDACTED" in dumped

        # 4. Malformed persisted JSON metadata is sanitized into limitations without leaking raw values
        conn = sqlite3.connect(db_path)
        conn.execute(
            "UPDATE audit_sessions SET audit_config_json = ?, selected_agents_json = ?, agent_statuses_json = ? WHERE id = ?",
            (json.dumps({"bad_key": "RAW_SENSITIVE_CONFIG"}), json.dumps("not_a_list"), json.dumps(["not_a_dict"]), s_u1),
        )
        conn.commit()
        conn.close()
        async with sf() as db:
            rep_mal = await svc.generate_report(db, user_id=u1, session_id=s_u1)
            lim_codes = {lim.code for lim in rep_mal.limitations}
            assert "MALFORMED_AUDIT_CONFIG" in lim_codes
            assert "MALFORMED_SELECTED_AGENTS" in lim_codes
            assert "MALFORMED_AGENT_STATUSES" in lim_codes
            assert "RAW_SENSITIVE_CONFIG" not in rep_mal.model_dump_json()

        # 5. Invalid persisted enum fails closed with sanitized REPORT_DATA_CORRUPTED (500)
        conn = sqlite3.connect(db_path)
        conn.execute("UPDATE audit_findings SET severity = 'BOGUS_ENUM_VALUE' WHERE session_id = ?", (s_u1,))
        conn.commit()
        conn.close()
        async with sf() as db:
            with pytest.raises(ReportingError) as e_enum:
                await svc.generate_report(db, user_id=u1, session_id=s_u1)
            assert e_enum.value.code == "REPORT_DATA_CORRUPTED"
            assert e_enum.value.http_status == 500
            assert "BOGUS_ENUM_VALUE" not in str(e_enum.value)

        # Restore valid severity, then test RedactionError fails closed
        conn = sqlite3.connect(db_path)
        conn.execute("UPDATE audit_findings SET severity = 'high' WHERE session_id = ?", (s_u1,))
        conn.commit()
        conn.close()

        def _boom_redact(*args, **kwargs):
            raise RedactionError("raw internal regex error")

        monkeypatch.setattr(reporting_mod.secret_redactor, "redact", _boom_redact)
        async with sf() as db:
            with pytest.raises(ReportingError) as e_red:
                await svc.generate_report(db, user_id=u1, session_id=s_u1)
            assert e_red.value.code == "REDACTION_FAILED"
            assert e_red.value.http_status == 500
            assert "raw internal" not in str(e_red.value)

        # Strict schema forbids extra fields
        with pytest.raises(Exception):
            AuditReportResponse.model_validate({"extra_unknown": True})
    finally:
        await engine.dispose()


def test_b221_persistence_regression_and_report_integration(tmp_path: Path):
    asyncio.run(_impl_test_persistence_regression(tmp_path))


async def _impl_test_persistence_regression(tmp_path: Path):
    engine, sf, _ = await _create_migrated_sessionmaker(tmp_path, "b221_reg.db")
    pers = AuditPersistenceService()
    rep_svc = AuditReportService()

    try:
        uid, pid, sid = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
        async with sf() as db:
            db.add(User(id=uid, email="reg@nexus.local", display_name="Reg"))
            await db.flush()
            db.add(EngineeringProject(id=pid, user_id=uid, name="RegProj", root_path=str(tmp_path)))
            await db.flush()
            db.add(
                AuditSession(
                    id=sid,
                    project_id=pid,
                    user_id=uid,
                    selected_agents_json=["security_auditor"],
                    status=AuditSessionStatus.RUNNING.value,
                    dedup_key="dk-reg",
                    attempt_count=1,
                )
            )
            await db.commit()

            finding = FindingCandidate(
                agent_id="security_auditor",
                rule_id="SEC-EVAL-001",
                rule_version="1.0.0",
                classification=FindingClassification.CONFIRMED_VULNERABILITY,
                severity=FindingSeverity.HIGH,
                confidence=0.95,
                verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                source_revision=VALID_SNAPSHOT_ID,
                source_path="src/app.py",
                line_start=12,
                line_end=12,
                title="Use of eval",
                description="eval executes arbitrary code.",
                evidence="eval(data)",
                suggested_fix="Use json.loads instead of eval.",
            )
            res = {
                "security_auditor": AgentRunResult(
                    agent_id="security_auditor",
                    status="completed",
                    source_revision=VALID_SNAPSHOT_ID,
                    findings=[finding],
                    diagnostics=[AgentDiagnostic(code="FILE_SKIPPED", message="Skipped binary file.")],
                )
            }
            persisted = await pers.persist_run_results(
                db,
                session_id=sid,
                project_id=pid,
                user_id=uid,
                snapshot_id=VALID_SNAPSHOT_ID,
                results=res,
            )
            assert persisted.status == AuditSessionStatus.COMPLETED.value

            report = await rep_svc.generate_report(db, user_id=uid, session_id=sid)
            assert report.status == AuditSessionStatus.COMPLETED
            assert report.completeness_status == ReportCompletenessStatus.COMPLETE
            assert report.findings.total == 1
            assert report.findings.items[0].rule_id == "SEC-EVAL-001"
            assert report.diagnostics.total == 1
    finally:
        await engine.dispose()


# =============================================================================
# Stage B2.2.1 Review Remediation Tests (B221-REV-01 & B221-REV-02)
# =============================================================================
def test_b221_rev01_corrupted_persisted_data_fails_closed(tmp_path: Path):
    asyncio.run(_impl_test_b221_rev01_corrupted_data(tmp_path))


async def _impl_test_b221_rev01_corrupted_data(tmp_path: Path):
    engine, sf, db_path = await _create_migrated_sessionmaker(tmp_path, "b221_rev01.db")
    svc = AuditReportService()
    builder = AuditReportBuilder()

    try:
        uid, pid, sid = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
        async with sf() as db:
            db.add(User(id=uid, email="rev01@nexus.local", display_name="Rev01"))
            await db.flush()
            proj = EngineeringProject(id=pid, user_id=uid, name="Rev01Proj", root_path=str(tmp_path))
            db.add(proj)
            await db.flush()
            sess = AuditSession(
                id=sid,
                project_id=pid,
                user_id=uid,
                selected_agents_json=["security_auditor"],
                status=AuditSessionStatus.COMPLETED.value,
                dedup_key="dk-rev01",
                agent_statuses_json={"security_auditor": "completed"},
            )
            db.add(sess)
            await db.flush()
            f_row = _seed_finding(session_id=sid, project_id=pid, user_id=uid)
            d_row = _seed_diagnostic(session_id=sid, project_id=pid, user_id=uid)
            db.add_all([f_row, d_row])
            await db.commit()
            fid, did = f_row.id, d_row.id

        # 1. Corrupted confidence=1.5 in SQLite -> sanitized REPORT_DATA_CORRUPTED (500)
        conn = sqlite3.connect(db_path)
        conn.execute("UPDATE audit_findings SET confidence = 1.5 WHERE id = ?", (fid,))
        conn.commit()
        conn.close()
        async with sf() as db:
            with pytest.raises(ReportingError) as e_conf_high:
                await svc.generate_report(db, user_id=uid, session_id=sid)
            assert e_conf_high.value.code == "REPORT_DATA_CORRUPTED"
            assert e_conf_high.value.http_status == 500
            assert "1.5" not in str(e_conf_high.value)
            assert "ValidationError" not in str(e_conf_high.value)
            assert "input_value" not in str(e_conf_high.value)

        # Restore confidence; test empty required finding string (agent_name="") in SQLite
        conn = sqlite3.connect(db_path)
        conn.execute("UPDATE audit_findings SET confidence = 0.9, agent_name = '' WHERE id = ?", (fid,))
        conn.commit()
        conn.close()
        async with sf() as db:
            with pytest.raises(ReportingError) as e_empty_agent:
                await svc.generate_report(db, user_id=uid, session_id=sid)
            assert e_empty_agent.value.code == "REPORT_DATA_CORRUPTED"
            assert e_empty_agent.value.http_status == 500
            assert "ValidationError" not in str(e_empty_agent.value)
            assert "input_value" not in str(e_empty_agent.value)

        # Restore agent_name; test empty required diagnostic string (diagnostic_code="") in SQLite
        conn = sqlite3.connect(db_path)
        conn.execute("UPDATE audit_findings SET agent_name = 'security_auditor' WHERE id = ?", (fid,))
        conn.execute("UPDATE audit_diagnostics SET diagnostic_code = '' WHERE id = ?", (did,))
        conn.commit()
        conn.close()
        async with sf() as db:
            with pytest.raises(ReportingError) as e_empty_diag:
                await svc.generate_report(db, user_id=uid, session_id=sid)
            assert e_empty_diag.value.code == "REPORT_DATA_CORRUPTED"
            assert e_empty_diag.value.http_status == 500
            assert "ValidationError" not in str(e_empty_diag.value)
            assert "input_value" not in str(e_empty_diag.value)

        # Direct builder checks for corrupted ORM attributes that SQLite NOT NULL rejects (None confidence / None timestamps)
        def _make_inputs(findings_list, diags_list):
            return AuditReportInputs(
                project=proj,
                session=sess,
                findings_slice=findings_list,
                total_findings_unfiltered=len(findings_list),
                total_findings_filtered=len(findings_list),
                findings_limit=50,
                findings_offset=0,
                diagnostics_slice=diags_list,
                total_diagnostics=len(diags_list),
                diagnostics_limit=50,
                diagnostics_offset=0,
                severity_counts={FindingSeverity.HIGH.value: len(findings_list)},
                classification_counts={FindingClassification.CONFIRMED_VULNERABILITY.value: len(findings_list)},
                verification_status_counts={FindingVerificationStatus.DETERMINISTIC_VERIFIED.value: len(findings_list)},
                finding_status_counts={FindingStatus.OPEN.value: len(findings_list)},
                diagnostic_severity_counts={DiagnosticSeverity.WARNING.value: len(diags_list)},
                findings_by_agent={"security_auditor": len(findings_list)},
                diagnostics_by_agent={"security_auditor": len(diags_list)},
            )

        # 2. confidence=None
        f_none_conf = _seed_finding(session_id=sid, project_id=pid, user_id=uid)
        f_none_conf.confidence = None  # type: ignore[assignment]
        with pytest.raises(ReportingError) as e_conf_none:
            builder.build(_make_inputs([f_none_conf], []))
        assert e_conf_none.value.code == "REPORT_DATA_CORRUPTED"
        assert e_conf_none.value.http_status == 500
        assert "NoneType" not in str(e_conf_none.value)
        assert "ValidationError" not in str(e_conf_none.value)

        # 3. Finding created_at=None
        f_none_ts = _seed_finding(session_id=sid, project_id=pid, user_id=uid)
        f_none_ts.created_at = None  # type: ignore[assignment]
        with pytest.raises(ReportingError) as e_ts_none:
            builder.build(_make_inputs([f_none_ts], []))
        assert e_ts_none.value.code == "REPORT_DATA_CORRUPTED"
        assert e_ts_none.value.http_status == 500
        assert "NoneType" not in str(e_ts_none.value)
        assert "AttributeError" not in str(e_ts_none.value)

        # 4. Diagnostic created_at=None
        d_none_ts = _seed_diagnostic(session_id=sid, project_id=pid, user_id=uid)
        d_none_ts.created_at = None  # type: ignore[assignment]
        with pytest.raises(ReportingError) as e_dts_none:
            builder.build(_make_inputs([], [d_none_ts]))
        assert e_dts_none.value.code == "REPORT_DATA_CORRUPTED"
        assert e_dts_none.value.http_status == 500
        assert "NoneType" not in str(e_dts_none.value)
    finally:
        await engine.dispose()


def test_b221_rev02_individual_combined_filters_and_owner_isolation(tmp_path: Path):
    asyncio.run(_impl_test_b221_rev02_filters(tmp_path))


async def _impl_test_b221_rev02_filters(tmp_path: Path):
    engine, sf, _ = await _create_migrated_sessionmaker(tmp_path, "b221_rev02.db")
    svc = AuditReportService()

    try:
        u1, u2 = str(uuid.uuid4()), str(uuid.uuid4())
        p1, p1_other = str(uuid.uuid4()), str(uuid.uuid4())
        s1, s1_other = str(uuid.uuid4()), str(uuid.uuid4())

        async with sf() as db:
            db.add_all(
                [
                    User(id=u1, email="f1@nexus.local", display_name="F1"),
                    User(id=u2, email="f2@nexus.local", display_name="F2"),
                ]
            )
            await db.flush()
            db.add_all(
                [
                    EngineeringProject(id=p1, user_id=u1, name="FilterProj1", root_path=str(tmp_path)),
                    EngineeringProject(id=p1_other, user_id=u1, name="FilterProj2", root_path=str(tmp_path)),
                ]
            )
            await db.flush()
            db.add_all(
                [
                    AuditSession(
                        id=s1,
                        project_id=p1,
                        user_id=u1,
                        selected_agents_json=["security_auditor", "code_review"],
                        status=AuditSessionStatus.COMPLETED.value,
                        dedup_key="dk-f1",
                        agent_statuses_json={"security_auditor": "completed", "code_review": "completed"},
                    ),
                    AuditSession(
                        id=s1_other,
                        project_id=p1_other,
                        user_id=u1,
                        selected_agents_json=["architecture"],
                        status=AuditSessionStatus.COMPLETED.value,
                        dedup_key="dk-f2",
                        agent_statuses_json={"architecture": "completed"},
                    ),
                ]
            )
            await db.flush()
            # 6 findings in s1 across severities, statuses, and agents:
            # 3x (HIGH, OPEN, security_auditor) -> tests combined filter + pagination
            # 1x (HIGH, TRIAGED, code_review)
            # 1x (CRITICAL, OPEN, security_auditor)
            # 1x (LOW, RESOLVED, code_review)
            db.add_all(
                [
                    _seed_finding(
                        session_id=s1, project_id=p1, user_id=u1,
                        agent_name="security_auditor", severity=FindingSeverity.HIGH.value,
                        finding_status=FindingStatus.OPEN.value, file_path="a.py", line_start=1,
                    ),
                    _seed_finding(
                        session_id=s1, project_id=p1, user_id=u1,
                        agent_name="security_auditor", severity=FindingSeverity.HIGH.value,
                        finding_status=FindingStatus.OPEN.value, file_path="b.py", line_start=2,
                    ),
                    _seed_finding(
                        session_id=s1, project_id=p1, user_id=u1,
                        agent_name="security_auditor", severity=FindingSeverity.HIGH.value,
                        finding_status=FindingStatus.OPEN.value, file_path="c.py", line_start=3,
                    ),
                    _seed_finding(
                        session_id=s1, project_id=p1, user_id=u1,
                        agent_name="code_review", severity=FindingSeverity.HIGH.value,
                        finding_status=FindingStatus.TRIAGED.value, file_path="d.py", line_start=4,
                    ),
                    _seed_finding(
                        session_id=s1, project_id=p1, user_id=u1,
                        agent_name="security_auditor", severity=FindingSeverity.CRITICAL.value,
                        finding_status=FindingStatus.OPEN.value, file_path="e.py", line_start=5,
                    ),
                    _seed_finding(
                        session_id=s1, project_id=p1, user_id=u1,
                        agent_name="code_review", severity=FindingSeverity.LOW.value,
                        finding_status=FindingStatus.RESOLVED.value, file_path="f.py", line_start=6,
                    ),
                    # Finding in a DIFFERENT project/session owned by u1 (must never leak into s1 filtered results)
                    _seed_finding(
                        session_id=s1_other, project_id=p1_other, user_id=u1,
                        agent_name="architecture", severity=FindingSeverity.MEDIUM.value,
                        finding_status=FindingStatus.ACCEPTED.value, file_path="other.py", line_start=99,
                    ),
                ]
            )
            await db.commit()

        async with sf() as db:
            # 1. Individual severity filter (4 HIGH findings in s1, paginated by 2)
            r_sev_p1 = await svc.generate_report(
                db, user_id=u1, session_id=s1, severity=FindingSeverity.HIGH, findings_limit=2, findings_offset=0
            )
            r_sev_p2 = await svc.generate_report(
                db, user_id=u1, session_id=s1, severity=FindingSeverity.HIGH, findings_limit=2, findings_offset=2
            )
            assert r_sev_p1.findings.total == 4
            assert len(r_sev_p1.findings.items) == 2 and r_sev_p1.findings.has_more is True
            assert len(r_sev_p2.findings.items) == 2 and r_sev_p2.findings.has_more is False
            assert all(f.severity == FindingSeverity.HIGH for f in r_sev_p1.findings.items + r_sev_p2.findings.items)
            # Session-wide summary & scan_coverage remain full unfiltered counts (6 total)
            assert r_sev_p1.scan_coverage.total_findings == 6
            assert r_sev_p1.summary.severity_counts["critical"] == 1
            assert r_sev_p1.summary.severity_counts["high"] == 4
            assert r_sev_p1.summary.severity_counts["low"] == 1

            # 2. Individual finding_status filter (4 OPEN findings in s1)
            r_st = await svc.generate_report(
                db, user_id=u1, session_id=s1, finding_status=FindingStatus.OPEN, findings_limit=3, findings_offset=0
            )
            assert r_st.findings.total == 4
            assert len(r_st.findings.items) == 3 and r_st.findings.has_more is True
            assert all(f.finding_status == FindingStatus.OPEN for f in r_st.findings.items)
            assert r_st.scan_coverage.total_findings == 6
            assert r_st.summary.finding_status_counts["triaged"] == 1
            assert r_st.summary.finding_status_counts["resolved"] == 1

            # 3. Individual agent_id filter (2 code_review findings in s1)
            r_ag = await svc.generate_report(
                db, user_id=u1, session_id=s1, agent_id="code_review", findings_limit=1, findings_offset=0
            )
            assert r_ag.findings.total == 2
            assert len(r_ag.findings.items) == 1 and r_ag.findings.has_more is True
            assert r_ag.findings.items[0].agent_id == "code_review"
            assert r_ag.scan_coverage.total_findings == 6

            # 4. Combined filter: severity=HIGH + finding_status=OPEN + agent_id=security_auditor (3 matches)
            r_comb_p1 = await svc.generate_report(
                db,
                user_id=u1,
                session_id=s1,
                severity=FindingSeverity.HIGH,
                finding_status=FindingStatus.OPEN,
                agent_id="security_auditor",
                findings_limit=2,
                findings_offset=0,
            )
            r_comb_p2 = await svc.generate_report(
                db,
                user_id=u1,
                session_id=s1,
                severity=FindingSeverity.HIGH,
                finding_status=FindingStatus.OPEN,
                agent_id="security_auditor",
                findings_limit=2,
                findings_offset=2,
            )
            assert r_comb_p1.findings.total == 3
            assert len(r_comb_p1.findings.items) == 2 and r_comb_p1.findings.has_more is True
            assert len(r_comb_p2.findings.items) == 1 and r_comb_p2.findings.has_more is False
            for f in r_comb_p1.findings.items + r_comb_p2.findings.items:
                assert f.severity == FindingSeverity.HIGH
                assert f.finding_status == FindingStatus.OPEN
                assert f.agent_id == "security_auditor"
            assert r_comb_p1.scan_coverage.total_findings == 6

            # 5. Cross-project / cross-session isolation: filtering s1 for s1_other's agent returns 0
            r_other_agent = await svc.generate_report(
                db, user_id=u1, session_id=s1, agent_id="architecture"
            )
            assert r_other_agent.findings.total == 0
            assert r_other_agent.findings.items == []
            assert r_other_agent.findings.has_more is False

            # 6. Cross-user isolation under filters: identical sanitized 404 to missing session
            with pytest.raises(ReportingError) as e_foreign:
                await svc.generate_report(
                    db,
                    user_id=u2,
                    session_id=s1,
                    severity=FindingSeverity.HIGH,
                    finding_status=FindingStatus.OPEN,
                    agent_id="security_auditor",
                )
            with pytest.raises(ReportingError) as e_missing:
                await svc.generate_report(
                    db,
                    user_id=u2,
                    session_id=str(uuid.uuid4()),
                    severity=FindingSeverity.HIGH,
                )
            assert e_foreign.value.code == "SESSION_NOT_FOUND"
            assert e_foreign.value.http_status == 404
            assert e_foreign.value.code == e_missing.value.code
            assert str(e_foreign.value) == str(e_missing.value)
    finally:
        await engine.dispose()


# =============================================================================
# Stage B2.2.2 Audit Comparison Tests
# =============================================================================
from app.aegis.comparison import (
    AuditComparisonEngine,
    AuditComparisonInputs,
    AuditComparisonService,
    COMPARISON_SCHEMA_VERSION,
    ComparisonError,
)
from app.schemas.aegis import (
    AuditComparisonResponse,
    ComparisonClassification,
    ComparisonMatchStrength,
    ExclusionConfigEquivalence,
)


def test_b222_matching_tiers_changes_triage_and_no_singleton_fallback(tmp_path: Path):
    asyncio.run(_impl_test_b222_matching(tmp_path))


async def _impl_test_b222_matching(tmp_path: Path):
    engine, sf, _ = await _create_migrated_sessionmaker(tmp_path, "b222_match.db")
    svc = AuditComparisonService()
    secret_root = str(tmp_path / "hidden_comparison_repo_root")

    try:
        uid, pid = str(uuid.uuid4()), str(uuid.uuid4())
        s_base, s_tgt = str(uuid.uuid4()), str(uuid.uuid4())
        t0 = datetime(2026, 12, 10, 1, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(minutes=5)
        t2 = t0 + timedelta(minutes=10)
        cfg = AuditBudgetConfig().model_dump()

        async with sf() as db:
            db.add(User(id=uid, email="cmp1@nexus.local", display_name="Cmp1"))
            await db.flush()
            db.add(
                EngineeringProject(
                    id=pid,
                    user_id=uid,
                    name="CmpProj",
                    root_path=secret_root,
                    excluded_globs_json=["*.lock"],
                    created_at=t0,
                    updated_at=t0,
                )
            )
            await db.flush()
            db.add_all(
                [
                    AuditSession(
                        id=s_base,
                        project_id=pid,
                        user_id=uid,
                        source_revision="rev_a",
                        snapshot_id="rev_a@snap:1111111111111111",
                        selected_agents_json=["security_auditor", "code_review"],
                        audit_config_json=cfg,
                        status=AuditSessionStatus.COMPLETED.value,
                        dedup_key="dk-cmp-b",
                        agent_statuses_json={"security_auditor": "completed", "code_review": "completed"},
                        started_at=t1,
                        completed_at=t1 + timedelta(seconds=3),
                    ),
                    AuditSession(
                        id=s_tgt,
                        project_id=pid,
                        user_id=uid,
                        source_revision="rev_b",
                        snapshot_id="rev_b@snap:2222222222222222",
                        selected_agents_json=["security_auditor", "code_review"],
                        audit_config_json=cfg,
                        status=AuditSessionStatus.COMPLETED.value,
                        dedup_key="dk-cmp-t",
                        agent_statuses_json={"security_auditor": "completed", "code_review": "completed"},
                        started_at=t2,
                        completed_at=t2 + timedelta(seconds=3),
                    ),
                ]
            )
            await db.flush()

            # 1. Exact PERSISTENT (identical fingerprint & fields)
            fp_pers = "a" * 64
            # 2. Triage-only change (open -> triaged) -> stays PERSISTENT with triage_changed=True
            fp_triage = "b" * 64
            # 3. Metadata-only change (title changed) -> CHANGED, technical_changed_fields == []
            fp_meta = "c" * 64
            # 4. Technical change (severity HIGH -> CRITICAL) -> CHANGED, technical_changed_fields == ["severity"]
            fp_tech = "d" * 64

            db.add_all(
                [
                    _seed_finding(session_id=s_base, project_id=pid, user_id=uid, fingerprint=fp_pers, file_path="p.py", line_start=1),
                    _seed_finding(session_id=s_tgt, project_id=pid, user_id=uid, fingerprint=fp_pers, file_path="p.py", line_start=1),

                    _seed_finding(session_id=s_base, project_id=pid, user_id=uid, fingerprint=fp_triage, file_path="t.py", line_start=2, finding_status=FindingStatus.OPEN.value),
                    _seed_finding(session_id=s_tgt, project_id=pid, user_id=uid, fingerprint=fp_triage, file_path="t.py", line_start=2, finding_status=FindingStatus.TRIAGED.value),

                    _seed_finding(session_id=s_base, project_id=pid, user_id=uid, fingerprint=fp_meta, file_path="m.py", line_start=3, title="Old title"),
                    _seed_finding(session_id=s_tgt, project_id=pid, user_id=uid, fingerprint=fp_meta, file_path="m.py", line_start=3, title="New title"),

                    _seed_finding(session_id=s_base, project_id=pid, user_id=uid, fingerprint=fp_tech, file_path="s.py", line_start=4, severity=FindingSeverity.HIGH.value),
                    _seed_finding(session_id=s_tgt, project_id=pid, user_id=uid, fingerprint=fp_tech, file_path="s.py", line_start=4, severity=FindingSeverity.CRITICAL.value),

                    # 5. Tier 2 structural_evidence match across line shift + rule_version upgrade (1.0.0 -> 1.1.0)
                    _seed_finding(session_id=s_base, project_id=pid, user_id=uid, rule_id="SEC-SHIFT", file_path="shift.py", line_start=10, evidence_snippet="os.system(cmd)"),
                    _seed_finding(session_id=s_tgt, project_id=pid, user_id=uid, rule_id="SEC-SHIFT", file_path="shift.py", line_start=25, evidence_snippet="os.system(cmd)"),

                    # 6. No structural singleton fallback: 1 unmatched on each side with differing evidence -> 2 INCONCLUSIVE
                    _seed_finding(session_id=s_base, project_id=pid, user_id=uid, rule_id="SEC-NOSING", file_path="ns.py", line_start=5, evidence_snippet="eval(a)"),
                    _seed_finding(session_id=s_tgt, project_id=pid, user_id=uid, rule_id="SEC-NOSING", file_path="ns.py", line_start=8, evidence_snippet="exec(b)"),

                    # 7. Unmatched baseline-only & target-only -> INCONCLUSIVE (NO_PER_FILE_MANIFEST; never NEW/RESOLVED)
                    _seed_finding(session_id=s_base, project_id=pid, user_id=uid, rule_id="SEC-ONLY-B", file_path="only_b.py", line_start=1),
                    _seed_finding(session_id=s_tgt, project_id=pid, user_id=uid, rule_id="SEC-ONLY-T", file_path="only_t.py", line_start=1, agent_name="code_review"),
                ]
            )
            await db.flush()
            # Upgrade rule_version on the shifted target finding
            await db.execute(
                update(AuditFinding)
                .where(AuditFinding.session_id == s_tgt, AuditFinding.rule_id == "SEC-SHIFT")
                .values(rule_version="1.1.0")
            )
            await db.commit()

        fixed_gen = datetime(2026, 12, 10, 2, 0, 0, tzinfo=timezone.utc)
        async with sf() as db:
            res1 = await svc.compare_sessions(db, user_id=uid, baseline_session_id=s_base, target_session_id=s_tgt, generated_at=fixed_gen)
            res2 = await svc.compare_sessions(db, user_id=uid, baseline_session_id=s_base, target_session_id=s_tgt, generated_at=fixed_gen)

        assert res1.comparison_schema_version == COMPARISON_SCHEMA_VERSION
        assert res1.model_dump_json() == res2.model_dump_json()
        assert secret_root not in res1.model_dump_json()
        assert "root_path" not in res1.project.model_dump()
        assert res1.revision_changed is True
        assert res1.snapshot_changed is True
        assert res1.config_compatible is True
        # Non-empty excluded_globs_json is STABLE because project.updated_at < min(started_at)
        assert res1.exclusion_config_status == ExclusionConfigEquivalence.STABLE
        # v0.6.3 never emits NEW or RESOLVED
        assert res1.summary.new == 0
        assert res1.summary.resolved == 0
        assert res1.summary.persistent == 2
        assert res1.summary.changed == 3
        assert res1.summary.inconclusive == 4
        assert res1.summary.triage_changed_count == 1
        assert "NO_PER_FILE_MANIFEST" in {lim.code for lim in res1.limitations}

        by_path = {(i.source_path, i.classification): i for i in res1.items.items if i.source_path in {"p.py", "t.py", "m.py", "s.py", "shift.py"}}
        assert by_path[("t.py", ComparisonClassification.PERSISTENT)].triage_changed is True
        assert by_path[("m.py", ComparisonClassification.CHANGED)].technical_changed_fields == []
        assert by_path[("m.py", ComparisonClassification.CHANGED)].metadata_changed_fields == ["title"]
        assert "severity" in by_path[("s.py", ComparisonClassification.CHANGED)].technical_changed_fields
        shift_item = by_path[("shift.py", ComparisonClassification.CHANGED)]
        assert shift_item.match_strength == ComparisonMatchStrength.STRUCTURAL_EVIDENCE
        assert "rule_version" in shift_item.technical_changed_fields
        assert "line_start" in shift_item.technical_changed_fields

        ns_items = [i for i in res1.items.items if i.source_path == "ns.py"]
        assert len(ns_items) == 2
        assert all(i.classification == ComparisonClassification.INCONCLUSIVE for i in ns_items)
        assert all(i.inconclusive_reason == "NO_PER_FILE_MANIFEST" for i in ns_items)
    finally:
        await engine.dispose()


def test_b222_duplicate_fingerprint_quarantine_and_ambiguous_structural_match():
    """Pure-engine unit test for duplicate fingerprint quarantine and ambiguous 1-to-many structural matches."""
    engine = AuditComparisonEngine()
    uid, pid = str(uuid.uuid4()), str(uuid.uuid4())
    s_b, s_t = str(uuid.uuid4()), str(uuid.uuid4())
    t0 = datetime(2026, 12, 10, 1, 0, 0, tzinfo=timezone.utc)
    proj = EngineeringProject(id=pid, user_id=uid, name="PureProj", root_path="/tmp/x", access_mode=AccessMode.LOCAL_FS.value, created_at=t0, updated_at=t0)
    b_sess = AuditSession(
        id=s_b, project_id=pid, user_id=uid, analysis_mode=AnalysisMode.DETERMINISTIC_LOCAL.value,
        selected_agents_json=["security_auditor"], audit_config_json=AuditBudgetConfig().model_dump(),
        status=AuditSessionStatus.COMPLETED.value, agent_statuses_json={"security_auditor": "completed"},
        started_at=t0 + timedelta(minutes=1), completed_at=t0 + timedelta(minutes=2),
    )
    t_sess = AuditSession(
        id=s_t, project_id=pid, user_id=uid, analysis_mode=AnalysisMode.DETERMINISTIC_LOCAL.value,
        selected_agents_json=["security_auditor"], audit_config_json=AuditBudgetConfig().model_dump(),
        status=AuditSessionStatus.COMPLETED.value, agent_statuses_json={"security_auditor": "completed"},
        started_at=t0 + timedelta(minutes=3), completed_at=t0 + timedelta(minutes=4),
    )

    dup_fp = "f" * 64
    b1 = _seed_finding(session_id=s_b, project_id=pid, user_id=uid, fingerprint=dup_fp, file_path="dup.py", line_start=1)
    b2 = _seed_finding(session_id=s_b, project_id=pid, user_id=uid, fingerprint=dup_fp, file_path="dup.py", line_start=2)
    t1 = _seed_finding(session_id=s_t, project_id=pid, user_id=uid, fingerprint=dup_fp, file_path="dup.py", line_start=1)

    # Ambiguous 1-to-2 structural evidence match
    ab1 = _seed_finding(session_id=s_b, project_id=pid, user_id=uid, rule_id="SEC-AMB", file_path="amb.py", line_start=10, evidence_snippet="eval(x)")
    at1 = _seed_finding(session_id=s_t, project_id=pid, user_id=uid, rule_id="SEC-AMB", file_path="amb.py", line_start=20, evidence_snippet="eval(x)")
    at2 = _seed_finding(session_id=s_t, project_id=pid, user_id=uid, rule_id="SEC-AMB", file_path="amb.py", line_start=30, evidence_snippet="eval(x)")

    res = engine.compare(
        AuditComparisonInputs(
            project=proj,
            baseline_session=b_sess,
            target_session=t_sess,
            baseline_findings=[b1, b2, ab1],
            target_findings=[t1, at1, at2],
            baseline_diagnostics=[],
            target_diagnostics=[],
        )
    )
    assert res.summary.inconclusive == 6
    dup_items = [i for i in res.items.items if i.source_path == "dup.py"]
    assert len(dup_items) == 3
    assert all(i.inconclusive_reason == "DUPLICATE_FINGERPRINT_COLLISION" for i in dup_items)
    assert all(i.match_strength == ComparisonMatchStrength.AMBIGUOUS for i in dup_items)

    amb_items = [i for i in res.items.items if i.source_path == "amb.py"]
    assert len(amb_items) == 3
    assert all(i.inconclusive_reason == "AMBIGUOUS_ONE_TO_MANY_MATCH" for i in amb_items)
    assert all(i.match_strength == ComparisonMatchStrength.AMBIGUOUS for i in amb_items)
    ab_item = next(i for i in amb_items if i.baseline_finding is not None)
    assert len(ab_item.candidate_finding_ids) == 2


def test_b222_incomplete_sessions_exclusions_diagnostics_filters_and_security(tmp_path: Path, monkeypatch):
    asyncio.run(_impl_test_b222_full_matrix(tmp_path, monkeypatch))


async def _impl_test_b222_full_matrix(tmp_path: Path, monkeypatch):
    engine, sf, db_path = await _create_migrated_sessionmaker(tmp_path, "b222_full.db")
    svc = AuditComparisonService()

    try:
        u1, u2 = str(uuid.uuid4()), str(uuid.uuid4())
        p1, p1_other = str(uuid.uuid4()), str(uuid.uuid4())
        s_b, s_t, s_other_proj, s_running = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
        t0 = datetime(2026, 12, 10, 1, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(minutes=5)
        t2 = t0 + timedelta(minutes=10)

        async with sf() as db:
            db.add_all([User(id=u1, email="c1@nexus.local", display_name="C1"), User(id=u2, email="c2@nexus.local", display_name="C2")])
            await db.flush()
            # Project updated AFTER baseline started -> EXCLUSION_CONFIG_UNVERIFIABLE
            db.add_all(
                [
                    EngineeringProject(id=p1, user_id=u1, name="P1", root_path=str(tmp_path), created_at=t0, updated_at=t1 + timedelta(minutes=1)),
                    EngineeringProject(id=p1_other, user_id=u1, name="P2", root_path=str(tmp_path), created_at=t0, updated_at=t0),
                ]
            )
            await db.flush()
            db.add_all(
                [
                    AuditSession(
                        id=s_b, project_id=p1, user_id=u1,
                        source_revision="same_rev", snapshot_id="same_rev@snap:aaaaaaaaaaaaaaaa",
                        selected_agents_json=["security_auditor", "code_review"],
                        audit_config_json=AuditBudgetConfig().model_dump(),
                        status=AuditSessionStatus.COMPLETED.value, dedup_key="dk-b",
                        agent_statuses_json={"security_auditor": "completed", "code_review": "completed"},
                        started_at=t1, completed_at=t1 + timedelta(seconds=2),
                    ),
                    # Partially completed target preserves positive matches but marks absences TARGET_SESSION_INCOMPLETE
                    AuditSession(
                        id=s_t, project_id=p1, user_id=u1,
                        source_revision="same_rev", snapshot_id="same_rev@snap:aaaaaaaaaaaaaaaa",
                        selected_agents_json=["security_auditor", "code_review"],
                        audit_config_json=AuditBudgetConfig().model_dump(),
                        status=AuditSessionStatus.PARTIALLY_COMPLETED.value, dedup_key="dk-t",
                        agent_statuses_json={"security_auditor": "completed", "code_review": "failed"},
                        started_at=t2, completed_at=t2 + timedelta(seconds=2),
                    ),
                    AuditSession(
                        id=s_other_proj, project_id=p1_other, user_id=u1,
                        status=AuditSessionStatus.COMPLETED.value, dedup_key="dk-op",
                    ),
                    AuditSession(
                        id=s_running, project_id=p1, user_id=u1,
                        status=AuditSessionStatus.RUNNING.value, dedup_key="dk-run",
                    ),
                ]
            )
            await db.flush()
            fp_keep = "1" * 64
            db.add_all(
                [
                    # Positive match preserved even on partially_completed target
                    _seed_finding(session_id=s_b, project_id=p1, user_id=u1, fingerprint=fp_keep, severity=FindingSeverity.CRITICAL.value, file_path="keep.py"),
                    _seed_finding(session_id=s_t, project_id=p1, user_id=u1, fingerprint=fp_keep, severity=FindingSeverity.CRITICAL.value, file_path="keep.py"),
                    # Unmatched baseline finding -> INCONCLUSIVE (TARGET_SESSION_INCOMPLETE)
                    _seed_finding(session_id=s_b, project_id=p1, user_id=u1, agent_name="code_review", severity=FindingSeverity.LOW.value, file_path="miss.py"),
                    # Duplicate diagnostics: 2 in baseline, 1 in target -> 1 pair in present_in_both, 1 in only_in_baseline
                    _seed_diagnostic(session_id=s_b, project_id=p1, user_id=u1, code="FILE_SKIPPED", source_path="a.bin"),
                    _seed_diagnostic(session_id=s_b, project_id=p1, user_id=u1, code="FILE_SKIPPED", source_path="a.bin"),
                    _seed_diagnostic(session_id=s_t, project_id=p1, user_id=u1, code="FILE_SKIPPED", source_path="a.bin"),
                    _seed_diagnostic(session_id=s_t, project_id=p1, user_id=u1, code="AGENT_EXECUTION_ERROR", severity=DiagnosticSeverity.ERROR.value, agent_id="code_review", source_path=None),
                ]
            )
            await db.commit()

        async with sf() as db:
            res = await svc.compare_sessions(db, user_id=u1, baseline_session_id=s_b, target_session_id=s_t)
            assert res.revision_changed is False
            assert res.snapshot_changed is False
            assert res.exclusion_config_status == ExclusionConfigEquivalence.UNVERIFIED
            assert res.summary.persistent == 1
            assert res.summary.inconclusive == 1
            miss_item = next(i for i in res.items.items if i.source_path == "miss.py")
            assert miss_item.inconclusive_reason == "TARGET_SESSION_INCOMPLETE"

            # Diagnostic multiset pairing preserves exact multiplicity and pairs both objects
            dc = res.diagnostics_comparison
            assert dc.present_in_both_count == 1
            assert dc.only_in_baseline_count == 1
            assert dc.only_in_target_count == 1
            assert dc.present_in_both[0].baseline_diagnostic.diagnostic_code == "FILE_SKIPPED"
            assert dc.present_in_both[0].target_diagnostic.diagnostic_code == "FILE_SKIPPED"

            # Complete summary vs. filtered pagination
            res_filt = await svc.compare_sessions(
                db, user_id=u1, baseline_session_id=s_b, target_session_id=s_t,
                classification=ComparisonClassification.PERSISTENT, limit=1, offset=0,
            )
            assert res_filt.summary.total == 2
            assert res_filt.summary.inconclusive == 1
            assert res_filt.items.total == 1
            assert len(res_filt.items.items) == 1
            assert res_filt.items.has_more is False

            # Ownership isolation (foreign user -> identical 404 to nonexistent)
            with pytest.raises(ComparisonError) as e_foreign:
                await svc.compare_sessions(db, user_id=u2, baseline_session_id=s_b, target_session_id=s_t)
            with pytest.raises(ComparisonError) as e_missing:
                await svc.compare_sessions(db, user_id=u2, baseline_session_id=str(uuid.uuid4()), target_session_id=str(uuid.uuid4()))
            assert e_foreign.value.code == "SESSION_NOT_FOUND" and e_foreign.value.http_status == 404
            assert str(e_foreign.value) == str(e_missing.value)

            # Cross-project rejection (400)
            with pytest.raises(ComparisonError) as e_cross:
                await svc.compare_sessions(db, user_id=u1, baseline_session_id=s_b, target_session_id=s_other_proj)
            assert e_cross.value.code == "CROSS_PROJECT_COMPARISON_DENIED" and e_cross.value.http_status == 400

            # Identical session rejection (400)
            with pytest.raises(ComparisonError) as e_same:
                await svc.compare_sessions(db, user_id=u1, baseline_session_id=s_b, target_session_id=s_b)
            assert e_same.value.code == "IDENTICAL_SESSION_COMPARISON" and e_same.value.http_status == 400

            # Non-terminal rejection (409)
            with pytest.raises(ComparisonError) as e_nonterm:
                await svc.compare_sessions(db, user_id=u1, baseline_session_id=s_b, target_session_id=s_running)
            assert e_nonterm.value.code == "SESSION_NOT_TERMINAL" and e_nonterm.value.http_status == 409

        # Corrupted DB data fails closed with COMPARISON_DATA_CORRUPTED (500)
        conn = sqlite3.connect(db_path)
        conn.execute("UPDATE audit_findings SET confidence = 2.5 WHERE session_id = ?", (s_b,))
        conn.commit()
        conn.close()
        async with sf() as db:
            with pytest.raises(ComparisonError) as e_corr:
                await svc.compare_sessions(db, user_id=u1, baseline_session_id=s_b, target_session_id=s_t)
            assert e_corr.value.code == "COMPARISON_DATA_CORRUPTED" and e_corr.value.http_status == 500
            assert "2.5" not in str(e_corr.value)

        # Restore confidence and test RedactionError fails closed
        conn = sqlite3.connect(db_path)
        conn.execute("UPDATE audit_findings SET confidence = 0.9 WHERE session_id = ?", (s_b,))
        conn.commit()
        conn.close()

        def _boom(*args, **kwargs):
            raise RedactionError("internal redaction boom")

        monkeypatch.setattr(reporting_mod.secret_redactor, "redact", _boom)
        async with sf() as db:
            with pytest.raises(ComparisonError) as e_red:
                await svc.compare_sessions(db, user_id=u1, baseline_session_id=s_b, target_session_id=s_t)
            assert e_red.value.code == "REDACTION_FAILED" and e_red.value.http_status == 500
            assert "internal redaction boom" not in str(e_red.value)

        # Strict schema forbids extra fields
        with pytest.raises(Exception):
            AuditComparisonResponse.model_validate({"unknown_extra": 1})
    finally:
        await engine.dispose()


def test_b222_comparison_limit_exceeded_fails_closed(tmp_path: Path, monkeypatch):
    asyncio.run(_impl_test_b222_limit_exceeded(tmp_path, monkeypatch))


async def _impl_test_b222_limit_exceeded(tmp_path: Path, monkeypatch):
    import app.aegis.comparison as comparison_mod

    engine, sf, _ = await _create_migrated_sessionmaker(tmp_path, "b222_limit.db")
    svc = AuditComparisonService()
    monkeypatch.setattr(comparison_mod, "MAX_FINDINGS_PER_SESSION", 2)

    try:
        uid, pid = str(uuid.uuid4()), str(uuid.uuid4())
        s_b, s_t = str(uuid.uuid4()), str(uuid.uuid4())
        async with sf() as db:
            db.add(User(id=uid, email="lim@nexus.local", display_name="Lim"))
            await db.flush()
            db.add(EngineeringProject(id=pid, user_id=uid, name="LimProj", root_path=str(tmp_path)))
            await db.flush()
            db.add_all(
                [
                    AuditSession(id=s_b, project_id=pid, user_id=uid, status=AuditSessionStatus.COMPLETED.value, dedup_key="dk-lb"),
                    AuditSession(id=s_t, project_id=pid, user_id=uid, status=AuditSessionStatus.COMPLETED.value, dedup_key="dk-lt"),
                ]
            )
            await db.flush()
            for i in range(3):
                db.add(_seed_finding(session_id=s_b, project_id=pid, user_id=uid, file_path=f"f{i}.py", line_start=i + 1))
            await db.commit()

        async with sf() as db:
            with pytest.raises(ComparisonError) as e_lim:
                await svc.compare_sessions(db, user_id=uid, baseline_session_id=s_b, target_session_id=s_t)
            assert e_lim.value.code == "COMPARISON_LIMIT_EXCEEDED"
            assert e_lim.value.http_status == 500
    finally:
        await engine.dispose()


# =============================================================================
# Stage B2.2.2 Review Remediation Tests (B222-REV-01..04)
# =============================================================================
def test_b222_rev01_filters_multipage_pagination_and_invalid_pagination(tmp_path: Path):
    asyncio.run(_impl_test_b222_rev01_filters_and_pagination(tmp_path))


async def _impl_test_b222_rev01_filters_and_pagination(tmp_path: Path):
    engine, sf, _ = await _create_migrated_sessionmaker(tmp_path, "b222_rev01_filt.db")
    svc = AuditComparisonService()

    try:
        uid, pid = str(uuid.uuid4()), str(uuid.uuid4())
        s_b, s_t = str(uuid.uuid4()), str(uuid.uuid4())
        t0 = datetime(2026, 12, 10, 1, 0, 0, tzinfo=timezone.utc)
        t1, t2 = t0 + timedelta(minutes=5), t0 + timedelta(minutes=10)
        cfg = AuditBudgetConfig().model_dump()

        async with sf() as db:
            db.add(User(id=uid, email="rev01f@nexus.local", display_name="Rev01F"))
            await db.flush()
            db.add(EngineeringProject(id=pid, user_id=uid, name="FiltProj", root_path=str(tmp_path), created_at=t0, updated_at=t0))
            await db.flush()
            db.add_all(
                [
                    AuditSession(
                        id=s_b, project_id=pid, user_id=uid, selected_agents_json=["security_auditor", "code_review"],
                        audit_config_json=cfg, status=AuditSessionStatus.COMPLETED.value, dedup_key="dk-rf-b",
                        agent_statuses_json={"security_auditor": "completed", "code_review": "completed"},
                        started_at=t1, completed_at=t1 + timedelta(seconds=2),
                    ),
                    AuditSession(
                        id=s_t, project_id=pid, user_id=uid, selected_agents_json=["security_auditor", "code_review"],
                        audit_config_json=cfg, status=AuditSessionStatus.COMPLETED.value, dedup_key="dk-rf-t",
                        agent_statuses_json={"security_auditor": "completed", "code_review": "completed"},
                        started_at=t2, completed_at=t2 + timedelta(seconds=2),
                    ),
                ]
            )
            await db.flush()
            fp1, fp2 = "1" * 64, "2" * 64
            # 5 total comparison items across agents, severities, and baseline-only / target-only:
            # 1) PERSISTENT, CRITICAL, security_auditor (matched)
            # 2) CHANGED, HIGH, security_auditor (matched, severity LOW -> HIGH)
            # 3) INCONCLUSIVE, HIGH, security_auditor (baseline-only)
            # 4) INCONCLUSIVE, HIGH, code_review (target-only)
            # 5) INCONCLUSIVE, LOW, code_review (target-only)
            db.add_all(
                [
                    _seed_finding(session_id=s_b, project_id=pid, user_id=uid, fingerprint=fp1, agent_name="security_auditor", severity=FindingSeverity.CRITICAL.value, file_path="a.py", line_start=1),
                    _seed_finding(session_id=s_t, project_id=pid, user_id=uid, fingerprint=fp1, agent_name="security_auditor", severity=FindingSeverity.CRITICAL.value, file_path="a.py", line_start=1),
                    _seed_finding(session_id=s_b, project_id=pid, user_id=uid, fingerprint=fp2, agent_name="security_auditor", severity=FindingSeverity.LOW.value, file_path="b.py", line_start=2),
                    _seed_finding(session_id=s_t, project_id=pid, user_id=uid, fingerprint=fp2, agent_name="security_auditor", severity=FindingSeverity.HIGH.value, file_path="b.py", line_start=2),
                    _seed_finding(session_id=s_b, project_id=pid, user_id=uid, agent_name="security_auditor", severity=FindingSeverity.HIGH.value, file_path="c_base_only.py", line_start=3),
                    _seed_finding(session_id=s_t, project_id=pid, user_id=uid, agent_name="code_review", severity=FindingSeverity.HIGH.value, file_path="d_tgt_only.py", line_start=4),
                    _seed_finding(session_id=s_t, project_id=pid, user_id=uid, agent_name="code_review", severity=FindingSeverity.LOW.value, file_path="e_tgt_only.py", line_start=5),
                ]
            )
            await db.commit()

        fixed_gen = datetime(2026, 12, 10, 3, 0, 0, tzinfo=timezone.utc)
        async with sf() as db:
            # A1. Independent severity filter (HIGH -> 3 items: 1 CHANGED target, 1 baseline-only, 1 target-only)
            r_sev = await svc.compare_sessions(
                db, user_id=uid, baseline_session_id=s_b, target_session_id=s_t,
                severity=FindingSeverity.HIGH, generated_at=fixed_gen,
            )
            assert r_sev.items.total == 3
            assert len(r_sev.items.items) == 3
            assert {i.source_path for i in r_sev.items.items} == {"b.py", "c_base_only.py", "d_tgt_only.py"}
            assert r_sev.summary.total == 5 and r_sev.summary.persistent == 1 and r_sev.summary.changed == 1 and r_sev.summary.inconclusive == 3

            # A2. Independent agent_id filter (code_review -> 2 items)
            r_ag = await svc.compare_sessions(
                db, user_id=uid, baseline_session_id=s_b, target_session_id=s_t,
                agent_id="code_review", generated_at=fixed_gen,
            )
            assert r_ag.items.total == 2
            assert all(i.agent_id == "code_review" for i in r_ag.items.items)
            assert r_ag.summary.total == 5

            # A3. Combined classification + severity + agent_id filter -> 1 item (c_base_only.py)
            r_comb = await svc.compare_sessions(
                db, user_id=uid, baseline_session_id=s_b, target_session_id=s_t,
                classification=ComparisonClassification.INCONCLUSIVE,
                severity=FindingSeverity.HIGH,
                agent_id="security_auditor",
                generated_at=fixed_gen,
            )
            assert r_comb.items.total == 1
            assert len(r_comb.items.items) == 1
            assert r_comb.items.items[0].source_path == "c_base_only.py"
            assert r_comb.items.items[0].baseline_finding is not None and r_comb.items.items[0].target_finding is None
            assert r_comb.summary.total == 5

            # B. Multi-page pagination across 5 items (limit=2 -> pages at offset 0, 2, 4, and beyond at 10)
            p1 = await svc.compare_sessions(db, user_id=uid, baseline_session_id=s_b, target_session_id=s_t, limit=2, offset=0, generated_at=fixed_gen)
            p2 = await svc.compare_sessions(db, user_id=uid, baseline_session_id=s_b, target_session_id=s_t, limit=2, offset=2, generated_at=fixed_gen)
            p3 = await svc.compare_sessions(db, user_id=uid, baseline_session_id=s_b, target_session_id=s_t, limit=2, offset=4, generated_at=fixed_gen)
            p_beyond = await svc.compare_sessions(db, user_id=uid, baseline_session_id=s_b, target_session_id=s_t, limit=2, offset=10, generated_at=fixed_gen)
            p2_repeat = await svc.compare_sessions(db, user_id=uid, baseline_session_id=s_b, target_session_id=s_t, limit=2, offset=2, generated_at=fixed_gen)

            assert p1.items.total == p2.items.total == p3.items.total == p_beyond.items.total == 5
            assert len(p1.items.items) == 2 and p1.items.has_more is True
            assert len(p2.items.items) == 2 and p2.items.has_more is True
            assert len(p3.items.items) == 1 and p3.items.has_more is False
            assert len(p_beyond.items.items) == 0 and p_beyond.items.has_more is False
            assert p2.model_dump_json() == p2_repeat.model_dump_json()
            assert [i.source_path for i in p1.items.items + p2.items.items + p3.items.items] == [
                "b.py", "a.py", "d_tgt_only.py", "c_base_only.py", "e_tgt_only.py"
            ]
            assert p1.summary == p2.summary == p3.summary == p_beyond.summary

            # C. Invalid pagination bounds (limit=0, limit=201, offset=-1)
            for bad_kwargs in ({"limit": 0}, {"limit": 201}, {"offset": -1}):
                with pytest.raises(ComparisonError) as e_pag:
                    await svc.compare_sessions(db, user_id=uid, baseline_session_id=s_b, target_session_id=s_t, **bad_kwargs)
                assert e_pag.value.code == "INVALID_PAGINATION"
                assert e_pag.value.http_status == 400
    finally:
        await engine.dispose()


def test_b222_rev01_fingerprint_mismatch_empty_evidence_and_exclusion_timestamps():
    """Pure-engine tests for D (FINGERPRINT_IDENTITY_MISMATCH), E (empty evidence), G (exclusion timestamps), and H (failed/cancelled/timed_out)."""
    engine = AuditComparisonEngine()
    uid, pid = str(uuid.uuid4()), str(uuid.uuid4())
    s_b, s_t = str(uuid.uuid4()), str(uuid.uuid4())
    t0 = datetime(2026, 12, 10, 1, 0, 0, tzinfo=timezone.utc)
    cfg = AuditBudgetConfig().model_dump()

    def _mk_proj(updated_at):
        return EngineeringProject(
            id=pid, user_id=uid, name="PureProj2", root_path="/tmp/x",
            access_mode=AccessMode.LOCAL_FS.value, created_at=t0, updated_at=updated_at,
        )

    def _mk_sess(sid, status, started_at, audit_config=None):
        return AuditSession(
            id=sid, project_id=pid, user_id=uid, analysis_mode=AnalysisMode.DETERMINISTIC_LOCAL.value,
            selected_agents_json=["security_auditor"], audit_config_json=cfg if audit_config is None else audit_config,
            status=status, agent_statuses_json={"security_auditor": "completed"},
            started_at=started_at, completed_at=(started_at + timedelta(seconds=1)) if started_at else None,
        )

    # D. FINGERPRINT_IDENTITY_MISMATCH (same fingerprint, different file_path/rule_id)
    shared_fp = "9" * 64
    fb_mis = _seed_finding(session_id=s_b, project_id=pid, user_id=uid, fingerprint=shared_fp, rule_id="RULE-A", file_path="a.py", line_start=1)
    ft_mis = _seed_finding(session_id=s_t, project_id=pid, user_id=uid, fingerprint=shared_fp, rule_id="RULE-B", file_path="b.py", line_start=1)

    # E. Empty normalized evidence (None, "", whitespace-only) on both sides -> never eligible for Tier 2
    fb_e1 = _seed_finding(session_id=s_b, project_id=pid, user_id=uid, rule_id="SEC-EMPTY", file_path="empty.py", line_start=1, evidence_snippet=None)
    ft_e1 = _seed_finding(session_id=s_t, project_id=pid, user_id=uid, rule_id="SEC-EMPTY", file_path="empty.py", line_start=2, evidence_snippet="")
    fb_e2 = _seed_finding(session_id=s_b, project_id=pid, user_id=uid, rule_id="SEC-WS", file_path="ws.py", line_start=1, evidence_snippet="   \t\n  ")
    ft_e2 = _seed_finding(session_id=s_t, project_id=pid, user_id=uid, rule_id="SEC-WS", file_path="ws.py", line_start=2, evidence_snippet=" ")

    res = engine.compare(
        AuditComparisonInputs(
            project=_mk_proj(t0),
            baseline_session=_mk_sess(s_b, AuditSessionStatus.COMPLETED.value, t0 + timedelta(minutes=1)),
            target_session=_mk_sess(s_t, AuditSessionStatus.COMPLETED.value, t0 + timedelta(minutes=2)),
            baseline_findings=[fb_mis, fb_e1, fb_e2],
            target_findings=[ft_mis, ft_e1, ft_e2],
            baseline_diagnostics=[],
            target_diagnostics=[],
        )
    )
    assert res.summary.new == 0 and res.summary.resolved == 0 and res.summary.inconclusive == 6
    mis_items = [i for i in res.items.items if i.inconclusive_reason == "FINGERPRINT_IDENTITY_MISMATCH"]
    assert len(mis_items) == 2
    assert all(i.match_strength == ComparisonMatchStrength.AMBIGUOUS for i in mis_items)
    empty_items = [i for i in res.items.items if i.source_path in {"empty.py", "ws.py"}]
    assert len(empty_items) == 4
    assert all(i.classification == ComparisonClassification.INCONCLUSIVE for i in empty_items)
    assert all(i.match_strength == ComparisonMatchStrength.NONE for i in empty_items)

    # G. Exclusion timestamp handling (4 cases)
    # G1: baseline.started_at is None -> UNVERIFIED
    r_g1 = engine.compare(AuditComparisonInputs(
        project=_mk_proj(t0),
        baseline_session=_mk_sess(s_b, AuditSessionStatus.COMPLETED.value, None),
        target_session=_mk_sess(s_t, AuditSessionStatus.COMPLETED.value, t0 + timedelta(minutes=2)),
        baseline_findings=[], target_findings=[], baseline_diagnostics=[], target_diagnostics=[],
    ))
    assert r_g1.exclusion_config_status == ExclusionConfigEquivalence.UNVERIFIED
    assert "EXCLUSION_CONFIG_UNVERIFIABLE" in {l.code for l in r_g1.limitations}

    # G2: target.started_at is None -> UNVERIFIED
    r_g2 = engine.compare(AuditComparisonInputs(
        project=_mk_proj(t0),
        baseline_session=_mk_sess(s_b, AuditSessionStatus.COMPLETED.value, t0 + timedelta(minutes=1)),
        target_session=_mk_sess(s_t, AuditSessionStatus.COMPLETED.value, None),
        baseline_findings=[], target_findings=[], baseline_diagnostics=[], target_diagnostics=[],
    ))
    assert r_g2.exclusion_config_status == ExclusionConfigEquivalence.UNVERIFIED
    assert "EXCLUSION_CONFIG_UNVERIFIABLE" in {l.code for l in r_g2.limitations}

    # G3: project.updated_at >= min(started_at) (equal boundary) -> UNVERIFIED
    r_g3 = engine.compare(AuditComparisonInputs(
        project=_mk_proj(t0 + timedelta(minutes=1)),
        baseline_session=_mk_sess(s_b, AuditSessionStatus.COMPLETED.value, t0 + timedelta(minutes=1)),
        target_session=_mk_sess(s_t, AuditSessionStatus.COMPLETED.value, t0 + timedelta(minutes=2)),
        baseline_findings=[], target_findings=[], baseline_diagnostics=[], target_diagnostics=[],
    ))
    assert r_g3.exclusion_config_status == ExclusionConfigEquivalence.UNVERIFIED
    assert "EXCLUSION_CONFIG_UNVERIFIABLE" in {l.code for l in r_g3.limitations}

    # G4: project.updated_at < min(started_at) -> STABLE
    r_g4 = engine.compare(AuditComparisonInputs(
        project=_mk_proj(t0),
        baseline_session=_mk_sess(s_b, AuditSessionStatus.COMPLETED.value, t0 + timedelta(minutes=1)),
        target_session=_mk_sess(s_t, AuditSessionStatus.COMPLETED.value, t0 + timedelta(minutes=2)),
        baseline_findings=[], target_findings=[], baseline_diagnostics=[], target_diagnostics=[],
    ))
    assert r_g4.exclusion_config_status == ExclusionConfigEquivalence.STABLE
    assert "EXCLUSION_CONFIG_UNVERIFIABLE" not in {l.code for l in r_g4.limitations}

    # H. Terminal statuses: failed, cancelled, timed_out preserve positive matches & mark absences INCONCLUSIVE
    fp_pos = "7" * 64
    for term_status in (AuditSessionStatus.FAILED.value, AuditSessionStatus.CANCELLED.value, AuditSessionStatus.TIMED_OUT.value):
        r_term = engine.compare(AuditComparisonInputs(
            project=_mk_proj(t0),
            baseline_session=_mk_sess(s_b, AuditSessionStatus.COMPLETED.value, t0 + timedelta(minutes=1)),
            target_session=_mk_sess(s_t, term_status, t0 + timedelta(minutes=2)),
            baseline_findings=[
                _seed_finding(session_id=s_b, project_id=pid, user_id=uid, fingerprint=fp_pos, file_path="pos.py"),
                _seed_finding(session_id=s_b, project_id=pid, user_id=uid, file_path="unmatched.py"),
            ],
            target_findings=[
                _seed_finding(session_id=s_t, project_id=pid, user_id=uid, fingerprint=fp_pos, file_path="pos.py", severity=FindingSeverity.CRITICAL.value),
            ],
            baseline_diagnostics=[], target_diagnostics=[],
        ))
        assert r_term.summary.changed == 1
        assert r_term.summary.inconclusive == 1
        assert r_term.summary.new == 0 and r_term.summary.resolved == 0
        unmatched_item = next(i for i in r_term.items.items if i.source_path == "unmatched.py")
        assert unmatched_item.inconclusive_reason == "TARGET_SESSION_INCOMPLETE"


def test_b222_rev01_diagnostic_limit_overflow_fails_closed(tmp_path: Path, monkeypatch):
    asyncio.run(_impl_test_b222_rev01_diag_limit(tmp_path, monkeypatch))


async def _impl_test_b222_rev01_diag_limit(tmp_path: Path, monkeypatch):
    import app.aegis.comparison as comparison_mod

    engine, sf, _ = await _create_migrated_sessionmaker(tmp_path, "b222_diag_lim.db")
    svc = AuditComparisonService()
    monkeypatch.setattr(comparison_mod, "MAX_DIAGNOSTICS_PER_SESSION", 2)

    try:
        uid, pid = str(uuid.uuid4()), str(uuid.uuid4())
        s_b, s_t = str(uuid.uuid4()), str(uuid.uuid4())
        async with sf() as db:
            db.add(User(id=uid, email="dlim@nexus.local", display_name="DLim"))
            await db.flush()
            db.add(EngineeringProject(id=pid, user_id=uid, name="DLimProj", root_path=str(tmp_path)))
            await db.flush()
            db.add_all(
                [
                    AuditSession(id=s_b, project_id=pid, user_id=uid, status=AuditSessionStatus.COMPLETED.value, dedup_key="dk-dlb"),
                    AuditSession(id=s_t, project_id=pid, user_id=uid, status=AuditSessionStatus.COMPLETED.value, dedup_key="dk-dlt"),
                ]
            )
            await db.flush()
            for i in range(3):
                db.add(_seed_diagnostic(session_id=s_t, project_id=pid, user_id=uid, source_path=f"d{i}.py"))
            await db.commit()

        async with sf() as db:
            with pytest.raises(ComparisonError) as e_dlim:
                await svc.compare_sessions(db, user_id=uid, baseline_session_id=s_b, target_session_id=s_t)
            assert e_dlim.value.code == "COMPARISON_LIMIT_EXCEEDED"
            assert e_dlim.value.http_status == 500
    finally:
        await engine.dispose()


def test_b222_rev02_rev03_rev04_config_paths_and_no_bare_asserts():
    """Regression tests for B222-REV-02 (empty/malformed/valid configs), B222-REV-03 (path normalization), and B222-REV-04 (explicit errors instead of assert)."""
    from app.aegis.comparison import _normalize_source_path

    # B222-REV-03: Path normalization unit checks
    assert _normalize_source_path("") == ""
    assert _normalize_source_path("   ") == ""
    assert _normalize_source_path(".") == ""
    assert _normalize_source_path("./") == ""
    assert _normalize_source_path("src/app.py") == "src/app.py"
    assert _normalize_source_path("./src/./app.py") == "src/app.py"
    # Unsafe traversal stays distinct and uncollapsed (never resolves against FS or collapses to safe path)
    assert _normalize_source_path("../etc/passwd") == "../etc/passwd"
    assert _normalize_source_path("src/../secret.py") == "src/../secret.py"

    engine = AuditComparisonEngine()
    uid, pid = str(uuid.uuid4()), str(uuid.uuid4())
    s_b, s_t = str(uuid.uuid4()), str(uuid.uuid4())
    t0 = datetime(2026, 12, 10, 1, 0, 0, tzinfo=timezone.utc)
    proj = EngineeringProject(
        id=pid, user_id=uid, name="Rev234Proj", root_path="/tmp/x",
        access_mode=AccessMode.LOCAL_FS.value, created_at=t0, updated_at=t0,
    )
    cfg_valid = AuditBudgetConfig().model_dump()
    cfg_diff = AuditBudgetConfig(max_files_read=50).model_dump()

    def _run_cfg(b_cfg, t_cfg, b_diags=(), t_diags=()):
        return engine.compare(
            AuditComparisonInputs(
                project=proj,
                baseline_session=AuditSession(
                    id=s_b, project_id=pid, user_id=uid, analysis_mode=AnalysisMode.DETERMINISTIC_LOCAL.value,
                    selected_agents_json=["security_auditor"], audit_config_json=b_cfg,
                    status=AuditSessionStatus.COMPLETED.value, agent_statuses_json={"security_auditor": "completed"},
                    started_at=t0 + timedelta(minutes=1), completed_at=t0 + timedelta(minutes=2),
                ),
                target_session=AuditSession(
                    id=s_t, project_id=pid, user_id=uid, analysis_mode=AnalysisMode.DETERMINISTIC_LOCAL.value,
                    selected_agents_json=["security_auditor"], audit_config_json=t_cfg,
                    status=AuditSessionStatus.COMPLETED.value, agent_statuses_json={"security_auditor": "completed"},
                    started_at=t0 + timedelta(minutes=3), completed_at=t0 + timedelta(minutes=4),
                ),
                baseline_findings=[_seed_finding(session_id=s_b, project_id=pid, user_id=uid, file_path="u.py")],
                target_findings=[],
                baseline_diagnostics=list(b_diags),
                target_diagnostics=list(t_diags),
            )
        )

    # B222-REV-02: Both empty -> incompatible + INCOMPATIBLE_AUDIT_CONFIG on both top-level and item
    r_empty = _run_cfg({}, {})
    assert r_empty.config_compatible is False
    assert "INCOMPATIBLE_AUDIT_CONFIG" in {l.code for l in r_empty.limitations}
    assert r_empty.items.items[0].inconclusive_reason == "INCOMPATIBLE_AUDIT_CONFIG"

    # B222-REV-02: Malformed configs -> incompatible + INCOMPATIBLE_AUDIT_CONFIG
    r_mal = _run_cfg("not-a-dict", "not-a-dict")
    assert r_mal.config_compatible is False
    assert "INCOMPATIBLE_AUDIT_CONFIG" in {l.code for l in r_mal.limitations}
    assert r_mal.items.items[0].inconclusive_reason == "INCOMPATIBLE_AUDIT_CONFIG"

    # B222-REV-02: Different valid configs -> incompatible
    r_diff = _run_cfg(cfg_valid, cfg_diff)
    assert r_diff.config_compatible is False
    assert r_diff.items.items[0].inconclusive_reason == "INCOMPATIBLE_AUDIT_CONFIG"

    # B222-REV-02 & B222-REV-03: Valid equal configs + blank/whitespace/None/dot diagnostic path grouping
    r_ok = _run_cfg(
        cfg_valid,
        cfg_valid,
        b_diags=[
            _seed_diagnostic(session_id=s_b, project_id=pid, user_id=uid, code="FILE_SKIPPED", source_path=None),
            _seed_diagnostic(session_id=s_b, project_id=pid, user_id=uid, code="FILE_SKIPPED", source_path="   "),
            _seed_diagnostic(session_id=s_b, project_id=pid, user_id=uid, code="FILE_SKIPPED", source_path="./src/./x.py"),
        ],
        t_diags=[
            _seed_diagnostic(session_id=s_t, project_id=pid, user_id=uid, code="FILE_SKIPPED", source_path=""),
            _seed_diagnostic(session_id=s_t, project_id=pid, user_id=uid, code="FILE_SKIPPED", source_path="src/x.py"),
        ],
    )
    r_ok_clean = _run_cfg(cfg_valid, cfg_valid)
    assert r_ok_clean.config_compatible is True
    assert "INCOMPATIBLE_AUDIT_CONFIG" not in {l.code for l in r_ok_clean.limitations}
    assert r_ok_clean.items.items[0].inconclusive_reason == "NO_PER_FILE_MANIFEST"

    assert r_ok.config_compatible is True
    assert "INCOMPATIBLE_AUDIT_CONFIG" not in {l.code for l in r_ok.limitations}
    assert r_ok.items.items[0].inconclusive_reason == "TARGET_COVERAGE_DIAGNOSTICS"
    # None, "", and "   " must group under source_path=None (never "."): 2 baseline + 1 target -> 1 shared, 1 baseline-only
    blank_grp = next(g for g in r_ok.diagnostics_comparison.groups if g.source_path is None)
    assert blank_grp.baseline_count == 2 and blank_grp.target_count == 1 and blank_grp.shared_count == 1
    assert all(g.source_path != "." for g in r_ok.diagnostics_comparison.groups)
    # "./src/./x.py" and "src/x.py" group together cleanly
    rel_grp = next(g for g in r_ok.diagnostics_comparison.groups if g.source_path == "src/x.py")
    assert rel_grp.shared_count == 1

    # B222-REV-04: Explicit ComparisonError (not AssertionError) when required finding ref is missing
    with pytest.raises(ComparisonError) as e_ref:
        AuditComparisonEngine._make_unmatched_item(
            baseline_finding=None,
            target_finding=None,
            match_strength=ComparisonMatchStrength.NONE,
            reason="NO_PER_FILE_MANIFEST",
            candidate_ids=[],
        )
    assert e_ref.value.code == "COMPARISON_DATA_CORRUPTED"
    assert e_ref.value.http_status == 500
