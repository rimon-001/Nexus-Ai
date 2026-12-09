import hashlib
import os
from pathlib import Path
import pytest
from pydantic import ValidationError

from app.aegis.agents import (
    AgentDiagnostic,
    AgentRunResult,
    FindingCandidate,
    ImmutableRepoSnapshot,
    ReadOnlyRepoView,
    RepoViewBudget,
    build_default_agent_registry,
    default_agent_registry,
)
from app.aegis.redactor import REDACTED_TOKEN, RedactionError, secret_redactor
from app.aegis.repo_access import LocalRepoReader, RepoAccessError, RepoFileEntry, RepoLimits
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


# 15. Existing six-agent deterministic behavior & repo immutability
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

    # Snapshot identity binds both base Git HEAD and immutable content digest
    revs = {r.source_revision for r in results.values()}
    assert len(revs) == 1
    snap_rev = next(iter(revs))
    assert snap_rev.startswith("70a63bde231e1fb879cc3eb94e044ec935f58a1d@snap:")
    for r in results.values():
        for f in r.findings:
            assert f.source_revision == snap_rev

    sec_rules = {f.rule_id for f in results["security_auditor"].findings}
    assert {"AEGIS-SEC-001", "AEGIS-SEC-002", "AEGIS-SEC-003", "AEGIS-SEC-004", "AEGIS-SEC-005", "AEGIS-SEC-006"} <= sec_rules

    for r in results.values():
        assert "AKIAIOSFODNN7EXAMPLE" not in r.model_dump_json()

    assert {"AEGIS-CR-001", "AEGIS-CR-002", "AEGIS-CR-003"} <= {f.rule_id for f in results["code_review"].findings}
    assert {"AEGIS-ARCH-001", "AEGIS-ARCH-002"} <= {f.rule_id for f in results["architecture"].findings}
    assert {"AEGIS-DBAPI-001", "AEGIS-DBAPI-002", "AEGIS-DBAPI-003"} <= {f.rule_id for f in results["database_api"].findings}
    assert {"AEGIS-QA-002", "AEGIS-QA-003"} <= {f.rule_id for f in results["qa_analyzer"].findings}
    assert {"AEGIS-DEVOPS-001", "AEGIS-DEVOPS-002", "AEGIS-DEVOPS-003", "AEGIS-DEVOPS-004", "AEGIS-DEVOPS-005"} <= {
        f.rule_id for f in results["devops_analyzer"].findings
    }
    assert _snapshot_tree(repo) == before_snap


def test_clean_repo_and_deterministic_repeated_execution(tmp_path):
    clean = _build_clean_fixture_repo(tmp_path)
    clean_res = default_agent_registry.run_selected(LocalRepoReader(clean))
    assert all(r.status == "completed" for r in clean_res.values())
    assert sum(len(r.findings) for r in clean_res.values()) == 0

    vuln = _build_vulnerable_fixture_repo(tmp_path)
    run1 = default_agent_registry.run_selected(LocalRepoReader(vuln))
    run2 = default_agent_registry.run_selected(LocalRepoReader(vuln))
    assert {k: v.model_dump() for k, v in run1.items()} == {k: v.model_dump() for k, v in run2.items()}


# 1 & 2. MED-01: Secrets in every visible field + fail-closed redaction failure
def test_med01_redacts_all_visible_fields_and_fails_closed_on_redaction_error(monkeypatch):
    secret = "AKIAIOSFODNN7EXAMPLE"
    fc = FindingCandidate(
        rule_id="AEGIS-TEST-001",
        rule_version="1.0.0",
        agent_id="security_auditor",
        classification=FindingClassification.INFORMATIONAL,
        severity=FindingSeverity.LOW,
        confidence=0.8,
        title=f"Secret in title {secret}",
        description=f"Secret in description {secret}",
        evidence=f"Secret in evidence {secret}",
        source_path="app/main.py",
        line_start=1,
        line_end=1,
        source_revision="abc1234@snap:0123456789abcdef",
        suggested_fix=f"Rotate {secret}",
    )
    dumped = fc.model_dump_json()
    assert secret not in dumped
    assert REDACTED_TOKEN in fc.title
    assert REDACTED_TOKEN in fc.description
    assert REDACTED_TOKEN in fc.evidence
    assert REDACTED_TOKEN in fc.suggested_fix

    # Fail closed if SecretRedactor raises an error; secret never echoed in exception
    def _boom(*args, **kwargs):
        raise RedactionError("REDACTION_ENGINE_ERROR")

    monkeypatch.setattr(secret_redactor, "redact", _boom)
    with pytest.raises(ValidationError) as exc_info:
        FindingCandidate(
            rule_id="AEGIS-TEST-002",
            rule_version="1.0.0",
            agent_id="security_auditor",
            classification=FindingClassification.INFORMATIONAL,
            severity=FindingSeverity.LOW,
            confidence=0.8,
            title="Title",
            description="Desc",
            evidence="Evid",
            source_path="app/main.py",
            source_revision="abc1234@snap:0123456789abcdef",
            suggested_fix="Fix",
        )
    assert "Secret redaction failed" in str(exc_info.value)


# 3 & 4. MED-02: Fabricated source paths and invalid/out-of-range line numbers rejected fail-closed
def test_med02_provenance_rejects_fabricated_paths_and_out_of_range_lines(tmp_path):
    repo = _build_clean_fixture_repo(tmp_path)
    reg = build_default_agent_registry()

    class _FabricatedPathAgent:
        agent_id = "fabricated_path_agent"
        allowed_globs: tuple[str, ...] = ()

        def analyze(self, repo_view: ReadOnlyRepoView) -> AgentRunResult:
            return AgentRunResult(
                agent_id=self.agent_id,
                status="completed",
                source_revision=repo_view.source_revision,
                findings=[
                    FindingCandidate(
                        rule_id="FAKE-001",
                        rule_version="1.0.0",
                        agent_id=self.agent_id,
                        classification=FindingClassification.INFORMATIONAL,
                        severity=FindingSeverity.LOW,
                        confidence=0.9,
                        title="Fabricated path",
                        description="Never read this file",
                        evidence="made up",
                        source_path="nonexistent.py",
                        line_start=1,
                        line_end=1,
                        source_revision=repo_view.source_revision,
                        suggested_fix="None",
                    )
                ],
            )

    class _BadLineAgent:
        agent_id = "bad_line_agent"
        allowed_globs: tuple[str, ...] = ()

        def analyze(self, repo_view: ReadOnlyRepoView) -> AgentRunResult:
            repo_view.read_file("app/service.py")
            return AgentRunResult(
                agent_id=self.agent_id,
                status="completed",
                source_revision=repo_view.source_revision,
                findings=[
                    FindingCandidate(
                        rule_id="FAKE-002",
                        rule_version="1.0.0",
                        agent_id=self.agent_id,
                        classification=FindingClassification.INFORMATIONAL,
                        severity=FindingSeverity.LOW,
                        confidence=0.9,
                        title="Out of range line",
                        description="Line 999 does not exist",
                        evidence="made up",
                        source_path="app/service.py",
                        line_start=999,
                        line_end=1000,
                        source_revision=repo_view.source_revision,
                        suggested_fix="None",
                    )
                ],
            )

    reg.register(_FabricatedPathAgent())
    reg.register(_BadLineAgent())

    results = reg.run_selected(
        LocalRepoReader(repo),
        agent_ids=["fabricated_path_agent", "bad_line_agent", "code_review"],
    )
    assert results["fabricated_path_agent"].status == "failed"
    assert results["fabricated_path_agent"].error_code == "PROVENANCE_VIOLATION"
    assert results["fabricated_path_agent"].findings == []

    assert results["bad_line_agent"].status == "failed"
    assert results["bad_line_agent"].error_code == "PROVENANCE_VIOLATION"
    assert results["bad_line_agent"].findings == []

    # Sibling agent remains unaffected
    assert results["code_review"].status == "completed"


# 5, 6, 7, 8. MED-03: Shared initial provider, independent byte budgets, repeated reads, oversized files
def test_med03_independent_agent_budgets_repeated_reads_and_oversized_rejection(tmp_path):
    repo = tmp_path / "budget_repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")  # 6 bytes
    (repo / "b.py").write_text("y = 2\n", encoding="utf-8")  # 6 bytes
    (repo / "oversized.py").write_text("z = 3\n" * 100, encoding="utf-8")  # 600 bytes

    # Shared provider has tight 20-byte limit; snapshot reads once (12 bytes), BOTH agents succeed independently
    shared_reader = LocalRepoReader(repo, limits=RepoLimits(max_files=50, max_file_bytes=200, max_total_bytes=20))
    results = default_agent_registry.run_selected(
        shared_reader,
        agent_ids=["code_review", "security_auditor"],
    )
    assert results["code_review"].status == "completed"
    assert results["security_auditor"].status == "completed"
    assert "SESSION_BYTE_LIMIT_EXCEEDED" not in [d.code for d in results["security_auditor"].diagnostics]
    assert shared_reader.bytes_read == 12

    # Pre-read byte budget enforcement & repeated reads accounting
    snap = ImmutableRepoSnapshot.capture(LocalRepoReader(repo, limits=RepoLimits(max_files=50, max_file_bytes=1024)))
    view = ReadOnlyRepoView(snap, budget=RepoViewBudget(max_files_read=5, max_total_bytes_read=15))
    assert view.read_file("a.py") == "x = 1\n"
    assert view.read_file("a.py") == "x = 1\n"  # repeated read counts (12 bytes total)
    with pytest.raises(RepoAccessError) as exc_info:
        view.read_file("a.py")  # 12 + 6 = 18 > 15
    assert exc_info.value.code == "AGENT_BYTE_BUDGET_EXCEEDED"
    with pytest.raises(RepoAccessError) as exc_info:
        view.read_file("oversized.py")  # 600 bytes rejected pre-read
    assert exc_info.value.code == "AGENT_BYTE_BUDGET_EXCEEDED"


# 9, 10, 11. MED-04: Mutation during capture (fail closed), mutation during execution (isolated + detected), cross-agent consistency
def test_med04_snapshot_mutation_during_capture_and_during_execution(tmp_path):
    repo = _build_clean_fixture_repo(tmp_path)

    # 9. Mutate repository during snapshot capture -> fail closed
    class _MutatingDuringCaptureProvider:
        def __init__(self, inner: LocalRepoReader) -> None:
            self._inner = inner
            self._mutated = False

        def get_source_revision(self) -> str:
            return self._inner.get_source_revision()

        def list_files(self) -> list[RepoFileEntry]:
            return self._inner.list_files()

        def read_file(self, relative_path: str) -> str:
            data = self._inner.read_file(relative_path)
            if not self._mutated:
                self._mutated = True
                (repo / "app" / "injected_mid_capture.py").write_text("x = 1\n", encoding="utf-8")
            return data

    mut_results = default_agent_registry.run_selected(
        _MutatingDuringCaptureProvider(LocalRepoReader(repo)),
        agent_ids=["code_review", "security_auditor"],
    )
    for res in mut_results.values():
        assert res.status == "failed"
        assert res.error_code == "SNAPSHOT_CONSISTENCY_ERROR"
        assert res.findings == []

    # 10 & 11. Mutate repository during agent execution -> agents read identical frozen snapshot + drift diagnostic emitted
    repo2 = _build_clean_fixture_repo(tmp_path / "exec_drift")
    reg = build_default_agent_registry()
    seen_contents: list[str] = []

    class _MutatingObserverAgent:
        agent_id = "mutating_observer"
        allowed_globs: tuple[str, ...] = ("*.py",)

        def analyze(self, repo_view: ReadOnlyRepoView) -> AgentRunResult:
            c1 = repo_view.read_file("app/service.py")
            # Simulate external process mutating disk mid-analysis
            (repo2 / "app" / "service.py").write_text("def add(a, b):\n    return 999999\n", encoding="utf-8")
            c2 = repo_view.read_file("app/service.py")
            seen_contents.extend([c1, c2])
            return AgentRunResult(
                agent_id=self.agent_id,
                status="completed",
                source_revision=repo_view.source_revision,
            )

    reg.register(_MutatingObserverAgent())
    exec_results = reg.run_selected(
        LocalRepoReader(repo2),
        agent_ids=["mutating_observer", "code_review"],
    )
    assert seen_contents[0] == seen_contents[1]  # frozen snapshot never mixed disk mutation
    assert exec_results["mutating_observer"].source_revision == exec_results["code_review"].source_revision
    assert any(d.code == "REPOSITORY_CHANGED_DURING_ANALYSIS" for d in exec_results["mutating_observer"].diagnostics)


# 12. LOW-01: Dot-segment, backslash, encoding, absolute, and traversal path rejection in ReadOnlyRepoView
def test_low01_repo_view_independently_rejects_malformed_and_traversal_paths(tmp_path):
    repo = _build_clean_fixture_repo(tmp_path)
    view = ReadOnlyRepoView(ImmutableRepoSnapshot.capture(LocalRepoReader(repo)))

    assert "def add" in view.read_file("app/service.py")
    for bad_path, expected_code in [
        ("./app/service.py", "PATH_ESCAPE_DENIED"),
        ("app/./service.py", "PATH_ESCAPE_DENIED"),
        ("../outside.py", "PATH_ESCAPE_DENIED"),
        ("app//service.py", "PATH_ESCAPE_DENIED"),
        ("app\\service.py", "PATH_ESCAPE_DENIED"),
        ("/etc/passwd", "ABSOLUTE_PATH_DENIED"),
        ("\\etc\\passwd", "ABSOLUTE_PATH_DENIED"),
        ("C:/Windows/win.ini", "ABSOLUTE_PATH_DENIED"),
        ("app/\x00bad.py", "INVALID_PATH_ENCODING"),
        ("app/\ud800.py", "INVALID_PATH_ENCODING"),
    ]:
        with pytest.raises(RepoAccessError) as exc_info:
            view.read_file(bad_path)
        assert exc_info.value.code == expected_code


# 13 & 14. LOW-02: Per-agent listing limits, deterministic order, and explicit truncation diagnostic
def test_low02_per_agent_listing_cap_and_truncation_reporting(tmp_path):
    repo = tmp_path / "many_files_repo"
    repo.mkdir()
    for name in ("d.py", "b.py", "a.py", "c.py"):
        (repo / name).write_text("x = 1\n", encoding="utf-8")

    snap = ImmutableRepoSnapshot.capture(LocalRepoReader(repo))
    view_capped = ReadOnlyRepoView(snap, budget=RepoViewBudget(max_files_listed=2))
    view_full = ReadOnlyRepoView(snap, budget=RepoViewBudget(max_files_listed=10))

    assert [e.relative_path for e in view_capped.list_files()] == ["a.py", "b.py"]
    assert view_capped.listing_truncated is True
    assert len(view_full.list_files()) == 4
    assert view_full.listing_truncated is False

    res = default_agent_registry.run_agent("code_review", snap, max_files_listed=2)
    assert res.status == "completed"
    assert res.files_inspected == 2
    assert any(d.code == "AGENT_LISTING_TRUNCATED" for d in res.diagnostics)


def test_finding_candidate_forbids_heuristic_as_confirmed_extra_fields_and_bad_ids():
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
            source_revision="abc1234@snap:0123456789abcdef",
            suggested_fix="Fix",
        )

    with pytest.raises(ValidationError):
        FindingCandidate(
            rule_id="bad rule id with spaces",
            rule_version="1.0.0",
            agent_id="security_auditor",
            classification=FindingClassification.INFORMATIONAL,
            severity=FindingSeverity.INFO,
            confidence=0.9,
            title="Info",
            description="Desc",
            evidence="line",
            source_path="app.py",
            source_revision="abc1234@snap:0123456789abcdef",
            suggested_fix="Fix",
        )


def test_unreadable_invalid_files_and_agent_crash_isolation(tmp_path):
    repo = tmp_path / "edge_repo"
    repo.mkdir()
    (repo / "broken.py").write_text("def bad(:\n    pass\n", encoding="utf-8")
    locked = repo / "unreadable.py"
    locked.write_text("x = 2\n", encoding="utf-8")
    os.chmod(locked, 0o000)

    try:
        results = default_agent_registry.run_selected(LocalRepoReader(repo))
        cr = results["code_review"]
        assert cr.status == "completed"
        diag_codes = {d.code for d in cr.diagnostics}
        assert "SYNTAX_ERROR" in diag_codes
        assert any(c in diag_codes for c in ("FILE_UNREADABLE", "FILE_OPEN_FAILED"))
    finally:
        os.chmod(locked, 0o600)

    reg = build_default_agent_registry()

    class _CrashingAgent:
        agent_id = "crashing_agent"
        allowed_globs: tuple[str, ...] = ()

        def analyze(self, repo_view: ReadOnlyRepoView) -> AgentRunResult:
            raise RuntimeError("simulated specialist crash")

    reg.register(_CrashingAgent())
    res = reg.run_selected(LocalRepoReader(_build_clean_fixture_repo(tmp_path / "iso")))
    assert res["crashing_agent"].status == "failed"
    assert res["crashing_agent"].error_code == "AGENT_EXECUTION_ERROR"
    assert res["security_auditor"].status == "completed"
