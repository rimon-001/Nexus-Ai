"""Deterministic read-only Code Review specialist agent."""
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

MAX_FUNCTION_LINES = 60


def _is_test_path(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return path.startswith("tests/") or "/tests/" in path or name.startswith("test_") or name.endswith("_test.py")


class CodeReviewAgent:
    agent_id = "code_review"
    allowed_globs: tuple[str, ...] = ("*.py",)

    def analyze(self, repo: ReadOnlyRepoView) -> AgentRunResult:
        findings: list[FindingCandidate] = []
        diagnostics: list[AgentDiagnostic] = []
        rev = repo.source_revision

        for entry in repo.list_files():
            path = entry.relative_path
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

            is_test = _is_test_path(path)

            for node in ast.walk(tree):
                if isinstance(node, ast.ExceptHandler) and node.type is None:
                    lineno = getattr(node, "lineno", None)
                    findings.append(
                        FindingCandidate(
                            rule_id="AEGIS-CR-001",
                            rule_version="1.0.0",
                            agent_id=self.agent_id,
                            classification=FindingClassification.PROBABLE_ISSUE,
                            verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                            severity=FindingSeverity.MEDIUM,
                            confidence=0.95,
                            title="Bare except clause catches system-exiting exceptions",
                            description="A bare 'except:' catches KeyboardInterrupt and SystemExit and hides unexpected bugs.",
                            evidence=extract_line_snippet(content, lineno),
                            source_path=path,
                            line_start=lineno,
                            line_end=lineno,
                            source_revision=rev,
                            suggested_fix="Catch specific exception types (e.g., ValueError, OSError) instead of bare except.",
                        )
                    )

                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    all_defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
                    for default in all_defaults:
                        if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                            lineno = getattr(node, "lineno", None)
                            findings.append(
                                FindingCandidate(
                                    rule_id="AEGIS-CR-002",
                                    rule_version="1.0.0",
                                    agent_id=self.agent_id,
                                    classification=FindingClassification.PROBABLE_ISSUE,
                                    verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                                    severity=FindingSeverity.MEDIUM,
                                    confidence=0.95,
                                    title=f"Mutable default argument in function '{node.name}'",
                                    description="Mutable default arguments are shared across invocations and cause subtle state leakage.",
                                    evidence=extract_line_snippet(content, lineno),
                                    source_path=path,
                                    line_start=lineno,
                                    line_end=lineno,
                                    source_revision=rev,
                                    suggested_fix="Use None as the default value and initialize a fresh list/dict/set inside the function body.",
                                )
                            )
                            break

                    if node.end_lineno is not None and (node.end_lineno - node.lineno + 1) > MAX_FUNCTION_LINES:
                        span = node.end_lineno - node.lineno + 1
                        findings.append(
                            FindingCandidate(
                                rule_id="AEGIS-CR-004",
                                rule_version="1.0.0",
                                agent_id=self.agent_id,
                                classification=FindingClassification.INFORMATIONAL,
                                verification_status=FindingVerificationStatus.HEURISTIC_UNVERIFIED,
                                severity=FindingSeverity.LOW,
                                confidence=0.8,
                                title=f"Long function '{node.name}' ({span} lines)",
                                description=f"Function spans {span} lines (threshold: {MAX_FUNCTION_LINES}), reducing readability and testability.",
                                evidence=extract_line_snippet(content, node.lineno),
                                source_path=path,
                                line_start=node.lineno,
                                line_end=node.end_lineno,
                                source_revision=rev,
                                suggested_fix="Decompose the function into smaller, single-responsibility helper functions.",
                            )
                        )

                if isinstance(node, ast.Assert) and not is_test:
                    lineno = getattr(node, "lineno", None)
                    findings.append(
                        FindingCandidate(
                            rule_id="AEGIS-CR-003",
                            rule_version="1.0.0",
                            agent_id=self.agent_id,
                            classification=FindingClassification.PROBABLE_ISSUE,
                            verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                            severity=FindingSeverity.LOW,
                            confidence=0.9,
                            title="Use of assert statement in non-test application code",
                            description="Python assert statements are stripped under '-O' optimization and raise bare AssertionError.",
                            evidence=extract_line_snippet(content, lineno),
                            source_path=path,
                            line_start=lineno,
                            line_end=lineno,
                            source_revision=rev,
                            suggested_fix="Replace runtime assertions with explicit conditional checks raising typed domain or HTTP exceptions.",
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
