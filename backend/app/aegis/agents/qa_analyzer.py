"""Deterministic read-only QA Analyzer specialist agent (never claims unexecuted tests failed)."""
import ast

from app.aegis.agents.base import (
    AgentDiagnostic,
    AgentRunResult,
    FindingCandidate,
    ReadOnlyRepoView,
    extract_line_snippet,
    sort_diagnostics_deterministically,
    sort_findings_deterministically,
)
from app.aegis.repo_access import RepoAccessError
from app.schemas.aegis import (
    FindingClassification,
    FindingSeverity,
    FindingVerificationStatus,
)


def _is_test_file(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name.startswith("test_") or name.endswith("_test.py")


def _function_has_assertion(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for node in ast.walk(func):
        if isinstance(node, ast.Assert):
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in ("raises", "warns", "fail") or node.func.attr.startswith("assert"):
                return True
    return False


def _has_skip_decorator(func: ast.FunctionDef | ast.AsyncFunctionDef) -> int | None:
    for dec in func.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Attribute) and target.attr == "skip":
            return getattr(dec, "lineno", func.lineno)
    return None


class QaAnalyzerAgent:
    agent_id = "qa_analyzer"
    allowed_globs: tuple[str, ...] = ("*.py",)

    def analyze(self, repo: ReadOnlyRepoView) -> AgentRunResult:
        findings: list[FindingCandidate] = []
        diagnostics: list[AgentDiagnostic] = []
        rev = repo.source_revision

        source_files: list[str] = []
        test_files: list[str] = []

        for entry in repo.list_files():
            path = entry.relative_path
            if _is_test_file(path):
                test_files.append(path)
            elif not path.endswith("__init__.py"):
                source_files.append(path)

        if source_files and not test_files:
            first_source = source_files[0]
            try:
                repo.read_file(first_source)
            except RepoAccessError as exc:
                diagnostics.append(AgentDiagnostic(code=exc.code, message=str(exc), source_path=first_source))
            else:
                findings.append(
                    FindingCandidate(
                        rule_id="AEGIS-QA-001",
                        rule_version="1.0.0",
                        agent_id=self.agent_id,
                        classification=FindingClassification.INFORMATIONAL,
                        verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                        severity=FindingSeverity.MEDIUM,
                        confidence=0.95,
                        title="No automated test files detected for repository source modules",
                        description=f"Found {len(source_files)} Python source file(s) and 0 test files.",
                        evidence=f"source_files={len(source_files)}, test_files=0 (first: {source_files[0]})",
                        source_path=source_files[0],
                        line_start=1,
                        line_end=1,
                        source_revision=rev,
                        suggested_fix="Add unit and integration tests under a tests/ directory covering core behaviors and edge cases.",
                    )
                )

        for path in test_files:
            try:
                content = repo.read_file(path)
            except RepoAccessError as exc:
                diagnostics.append(AgentDiagnostic(code=exc.code, message=str(exc), source_path=path))
                continue

            try:
                tree = ast.parse(content, filename=path)
            except SyntaxError as exc:
                diagnostics.append(
                    AgentDiagnostic(code="SYNTAX_ERROR", message=f"Python parse error: {exc.msg}", source_path=path)
                )
                continue

            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                if not node.name.startswith("test_"):
                    continue

                skip_line = _has_skip_decorator(node)
                if skip_line is not None:
                    findings.append(
                        FindingCandidate(
                            rule_id="AEGIS-QA-003",
                            rule_version="1.0.0",
                            agent_id=self.agent_id,
                            classification=FindingClassification.INFORMATIONAL,
                            verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                            severity=FindingSeverity.LOW,
                            confidence=0.95,
                            title=f"Unconditionally skipped test '{node.name}'",
                            description="Unconditionally skipped tests silently reduce effective regression coverage.",
                            evidence=extract_line_snippet(content, skip_line),
                            source_path=path,
                            line_start=skip_line,
                            line_end=skip_line,
                            source_revision=rev,
                            suggested_fix="Re-enable the test or replace unconditional skip with a tracked conditional skipif.",
                        )
                    )

                if not _function_has_assertion(node):
                    findings.append(
                        FindingCandidate(
                            rule_id="AEGIS-QA-002",
                            rule_version="1.0.0",
                            agent_id=self.agent_id,
                            classification=FindingClassification.PROBABLE_ISSUE,
                            verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                            severity=FindingSeverity.LOW,
                            confidence=0.9,
                            title=f"Test function '{node.name}' contains no assertions",
                            description="A test without assertions or pytest.raises checks verifies only that no exception occurred, not correctness.",
                            evidence=extract_line_snippet(content, node.lineno),
                            source_path=path,
                            line_start=node.lineno,
                            line_end=node.end_lineno or node.lineno,
                            source_revision=rev,
                            suggested_fix="Add explicit assertions verifying expected outputs or state transitions.",
                        )
                    )

        stats = repo.stats
        return AgentRunResult(
            agent_id=self.agent_id,
            status="completed",
            source_revision=rev,
            findings=sort_findings_deterministically(findings),
            diagnostics=sort_diagnostics_deterministically(diagnostics),
            files_inspected=stats.files_read,
            bytes_inspected=stats.bytes_read,
        )
