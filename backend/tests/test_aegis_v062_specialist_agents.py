import hashlib
import os
from pathlib import Path
import pytest
from pydantic import ValidationError

from app.aegis.agents import (
    AgentDiagnostic,
    AgentRunResult,
    FindingCandidate,
    ReadOnlyRepoView,
    RepoViewBudget,
    build_default_agent_registry,
    default_agent_registry,
)
from app.aegis.redactor import REDACTED_TOKEN
from app.aegis.repo_access import LocalRepoReader, RepoAccessError, RepoLimits
from app.schemas.aegis import (
    FindingClassification,
    FindingSeverity,
    FindingVerificationStatus,
)


def _snapshot_tree(root: Path) -> dict[str, str]:
    snap: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            try:
                snap[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
            except OSError:
                snap[rel] = "UNREADABLE"
    return snap


def _build_vulnerable_fixture_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "fixture_vuln_repo"
    (repo / "app" / "api").mkdir(parents=True)
    (repo / "app" / "db").mkdir(parents=True)
    (repo / "alembic" / "versions").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".git" / "refs" / "heads").mkdir(parents=True)

    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (repo / ".git" / "refs" / "heads" / "main").write_text(
        "70a63bde231e1fb879cc3eb94e044ec935f58a1d\n", encoding="utf-8"
    )

    (repo / "app" / "api" / "routes.py").write_text(
        'import os\n'
        'import pickle\n'
        'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
        'DEBUG = True\n'
        'class _R:\n'
        '    def get(self, p): return lambda fn: fn\n'
        'router = _R()\n'
        '@router.get("/items")\n'
        'def list_items(cache=[]):\n'
        '    try:\n'
        '        assert cache is not None\n'
        '        eval("1+1")\n'
        '        os.system("echo hi")\n'
        '        pickle.loads(b"")\n'
        '        db.execute(f"SELECT * FROM users WHERE id={1}")\n'
        '    except:\n'
        '        pass\n'
        '    return cache\n',
        encoding="utf-8",
    )

    (repo / "app" / "mod_a.py").write_text("import app.mod_b\n", encoding="utf-8")
    (repo / "app" / "mod_b.py").write_text("import app.mod_a\n", encoding="utf-8")
    (repo / "app" / "db" / "models.py").write_text(
        'from app.api import routes\n'
        'class Item:\n'
        '    owner_id = mapped_column(ForeignKey("users.id"), nullable=False)\n',
        encoding="utf-8",
    )

    (repo / "alembic" / "versions" / "0001_init.py").write_text(
        'revision = "0001_init"\ndown_revision = "missing_parent"\n', encoding="utf-8"
    )

    (repo / "tests" / "test_sample.py").write_text(
        'import pytest\n'
        '@pytest.mark.skip(reason="todo")\n'
        'def test_skipped_case():\n'
        '    assert True\n'
        'def test_no_assertions():\n'
        '    x = 1 + 1\n',
        encoding="utf-8",
    )

    (repo / "Dockerfile").write_text("FROM python:latest\nCOPY . /app\n", encoding="utf-8")
    (repo / "requirements.txt").write_text("fastapi\nuvicorn==0.30.0\n", encoding="utf-8")
    (repo / ".github" / "workflows" / "ci.yml").write_text(
        "jobs:\n  test:\n    steps:\n      - uses: actions/checkout@main\n", encoding="utf-8"
    )
    return repo


def _build_clean_fixture_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "fixture_clean_repo"
    (repo / "app").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / ".git" / "refs" / "heads").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (repo / ".git" / "refs" / "heads" / "main").write_text(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", encoding="utf-8"
    )
    (repo / "app" / "service.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8"
    )
    (repo / "tests" / "test_service.py").write_text(
        "def test_add():\n    assert 1 + 1 == 2\n", encoding="utf-8"
    )
    (repo / "Dockerfile").write_text(
        "FROM python:3.12-slim\nUSER appuser\nHEALTHCHECK CMD true\n", encoding="utf-8"
    )
    (repo / "requirements.txt").write_text("fastapi==0.115.0\n", encoding="utf-8")
    return repo


def test_all_six_agents_detect_fixture_issues_redact_secrets_and_leave_repo_unchanged(tmp_path):
    repo = _build_vulnerable_fixture_repo(tmp_path)
    before_snap = _snapshot_tree(repo)

    reader = LocalRepoReader(repo)
    assert default_agent_registry.list_agent_ids() == [
        "architecture",
        "code_review",
        "database_api",
        "devops_analyzer",
        "qa_analyzer",
        "security_auditor",
    ]

    results = default_agent_registry.run_selected(reader)
    assert all(r.status == "completed" for r in results.values())

    expected_rev = "70a63bde231e1fb879cc3eb94e044ec935f58a1d"
    for r in results.values():
        assert r.source_revision == expected_rev
        for f in r.findings:
            assert f.source_revision == expected_rev

    sec_rules = {f.rule_id for f in results["security_auditor"].findings}
    assert {"AEGIS-SEC-001", "AEGIS-SEC-002", "AEGIS-SEC-003", "AEGIS-SEC-004", "AEGIS-SEC-005", "AEGIS-SEC-006"} <= sec_rules

    for r in results.values():
        dumped = r.model_dump_json()
        assert "AKIAIOSFODNN7EXAMPLE" not in dumped
    sec005 = [f for f in results["security_auditor"].findings if f.rule_id == "AEGIS-SEC-005"]
    assert sec005 and REDACTED_TOKEN in sec005[0].evidence

    assert {"AEGIS-CR-001", "AEGIS-CR-002", "AEGIS-CR-003"} <= {f.rule_id for f in results["code_review"].findings}
    assert {"AEGIS-ARCH-001", "AEGIS-ARCH-002"} <= {f.rule_id for f in results["architecture"].findings}
    assert {"AEGIS-DBAPI-001", "AEGIS-DBAPI-002", "AEGIS-DBAPI-003"} <= {f.rule_id for f in results["database_api"].findings}
    assert {"AEGIS-QA-002", "AEGIS-QA-003"} <= {f.rule_id for f in results["qa_analyzer"].findings}
    assert {"AEGIS-DEVOPS-001", "AEGIS-DEVOPS-002", "AEGIS-DEVOPS-003", "AEGIS-DEVOPS-004", "AEGIS-DEVOPS-005"} <= {
        f.rule_id for f in results["devops_analyzer"].findings
    }

    assert _snapshot_tree(repo) == before_snap


def test_clean_repo_produces_zero_findings(tmp_path):
    repo = _build_clean_fixture_repo(tmp_path)
    results = default_agent_registry.run_selected(LocalRepoReader(repo))
    assert all(r.status == "completed" for r in results.values())
    assert sum(len(r.findings) for r in results.values()) == 0


def test_deterministic_repeated_execution(tmp_path):
    repo = _build_vulnerable_fixture_repo(tmp_path)
    run1 = default_agent_registry.run_selected(LocalRepoReader(repo))
    run2 = default_agent_registry.run_selected(LocalRepoReader(repo))
    assert {k: v.model_dump() for k, v in run1.items()} == {k: v.model_dump() for k, v in run2.items()}


def test_unreadable_invalid_oversized_files_and_path_traversal_handled_safely(tmp_path):
    repo = tmp_path / "edge_repo"
    repo.mkdir()
    (repo / "broken.py").write_text("def bad(:\n    pass\n", encoding="utf-8")
    (repo / "oversized.py").write_text("x = 1\n" * 500, encoding="utf-8")
    locked = repo / "unreadable.py"
    locked.write_text("x = 2\n", encoding="utf-8")
    os.chmod(locked, 0o000)

    try:
        reader = LocalRepoReader(repo, limits=RepoLimits(max_files=50, max_file_bytes=200, max_total_bytes=4096))
        view = ReadOnlyRepoView(reader, budget=RepoViewBudget())

        for bad in ("../outside.py", "/etc/passwd"):
            with pytest.raises(RepoAccessError) as exc_info:
                view.read_file(bad)
            assert exc_info.value.code == "PATH_ESCAPE_DENIED"

        results = default_agent_registry.run_selected(reader)
        cr = results["code_review"]
        assert cr.status == "completed"
        diag_codes = {d.code for d in cr.diagnostics}
        assert "SYNTAX_ERROR" in diag_codes
        assert any(c in diag_codes for c in ("FILE_UNREADABLE", "FILE_OPEN_FAILED"))
    finally:
        os.chmod(locked, 0o600)


def test_diagnostics_redact_secrets_and_independent_per_agent_budgets(tmp_path):
    diag = AgentDiagnostic(code="ERR", message="Failed near AKIAIOSFODNN7EXAMPLE")
    assert "AKIAIOSFODNN7EXAMPLE" not in diag.message
    assert REDACTED_TOKEN in diag.message

    repo = _build_clean_fixture_repo(tmp_path)
    reader = LocalRepoReader(repo)
    # Tight 1-file budget per agent: each agent gets its own independent 1-file budget
    results = default_agent_registry.run_selected(
        reader,
        agent_ids=["code_review", "architecture"],
        max_files_read=1,
    )
    assert results["code_review"].files_inspected == 1
    assert results["architecture"].files_inspected == 1
    assert any(d.code == "AGENT_FILE_BUDGET_EXCEEDED" for d in results["code_review"].diagnostics)


def test_finding_candidate_forbids_heuristic_as_confirmed_and_extra_fields():
    with pytest.raises(ValidationError):
        FindingCandidate(
            rule_id="R-1",
            rule_version="1.0.0",
            agent_id="security_auditor",
            classification=FindingClassification.CONFIRMED_VULNERABILITY,
            verification_status=FindingVerificationStatus.HEURISTIC_UNVERIFIED,
            severity=FindingSeverity.HIGH,
            confidence=0.6,
            title="Heuristic",
            description="Heuristic only",
            evidence="line",
            source_path="app.py",
            source_revision="abc1234",
            suggested_fix="Fix",
        )

    with pytest.raises(ValidationError):
        FindingCandidate(
            rule_id="R-1",
            rule_version="1.0.0",
            agent_id="security_auditor",
            classification=FindingClassification.INFORMATIONAL,
            severity=FindingSeverity.INFO,
            confidence=0.9,
            title="Info",
            description="Desc",
            evidence="line",
            source_path="app.py",
            source_revision="abc1234",
            suggested_fix="Fix",
            unexpected_extra_field="boom",  # type: ignore[call-arg]
        )


def test_agent_isolation_failure_does_not_corrupt_other_agents(tmp_path):
    repo = _build_clean_fixture_repo(tmp_path)
    reg = build_default_agent_registry()

    class _CrashingAgent:
        agent_id = "crashing_agent"
        allowed_globs: tuple[str, ...] = ()

        def analyze(self, repo_view: ReadOnlyRepoView) -> AgentRunResult:
            raise RuntimeError("simulated specialist crash")

    reg.register(_CrashingAgent())
    results = reg.run_selected(LocalRepoReader(repo))
    assert results["crashing_agent"].status == "failed"
    assert results["crashing_agent"].error_code == "AGENT_EXECUTION_ERROR"
    assert results["security_auditor"].status == "completed"
    assert results["code_review"].status == "completed"
