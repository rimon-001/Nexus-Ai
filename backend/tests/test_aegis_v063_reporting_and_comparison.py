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
