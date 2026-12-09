"""Deterministic read-only Database & API specialist agent."""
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


def _extract_str_assign(tree: ast.AST, target_name: str) -> tuple[str | None, int | None]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if (
                    isinstance(t, ast.Name)
                    and t.id == target_name
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, str)
                ):
                    return node.value.value, node.lineno
        elif isinstance(node, ast.AnnAssign):
            if (
                isinstance(node.target, ast.Name)
                and node.target.id == target_name
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                return node.value.value, node.lineno
    return None, None


class DatabaseApiAgent:
    agent_id = "database_api"
    allowed_globs: tuple[str, ...] = ("*.py",)

    def analyze(self, repo: ReadOnlyRepoView) -> AgentRunResult:
        findings: list[FindingCandidate] = []
        diagnostics: list[AgentDiagnostic] = []
        rev = repo.source_revision

        migrations: list[tuple[str, str, str | None, int, str]] = []

        for entry in repo.list_files():
            path = entry.relative_path
            if path.startswith("tests/") or "/tests/" in path:
                continue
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

            if "alembic/versions/" in path or path.startswith("migrations/"):
                mig_rev, rev_line = _extract_str_assign(tree, "revision")
                down_rev, _ = _extract_str_assign(tree, "down_revision")
                if mig_rev:
                    migrations.append((path, mig_rev, down_rev, rev_line or 1, content))

            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func_name = (
                        node.func.id
                        if isinstance(node.func, ast.Name)
                        else node.func.attr if isinstance(node.func, ast.Attribute) else None
                    )
                    if func_name in ("mapped_column", "Column"):
                        has_fk = any(
                            isinstance(arg, ast.Call)
                            and (
                                (isinstance(arg.func, ast.Name) and arg.func.id == "ForeignKey")
                                or (isinstance(arg.func, ast.Attribute) and arg.func.attr == "ForeignKey")
                            )
                            for arg in node.args
                        )
                        has_index = any(
                            kw.arg == "index" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                            for kw in node.keywords
                        )
                        has_pk = any(
                            kw.arg == "primary_key" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                            for kw in node.keywords
                        )
                        if has_fk and not has_index and not has_pk:
                            lineno = getattr(node, "lineno", None)
                            findings.append(
                                FindingCandidate(
                                    rule_id="AEGIS-DBAPI-001",
                                    rule_version="1.0.0",
                                    agent_id=self.agent_id,
                                    classification=FindingClassification.PROBABLE_ISSUE,
                                    verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                                    severity=FindingSeverity.MEDIUM,
                                    confidence=0.9,
                                    title="Foreign key column lacks index=True",
                                    description="Unindexed foreign key columns degrade join and cascade-delete performance as tables grow.",
                                    evidence=extract_line_snippet(content, lineno),
                                    source_path=path,
                                    line_start=lineno,
                                    line_end=lineno,
                                    source_revision=rev,
                                    suggested_fix="Add index=True to the foreign key column definition and include an index in the migration.",
                                )
                            )

                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for dec in node.decorator_list:
                        if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                            if (
                                dec.func.attr == "get"
                                and isinstance(dec.func.value, ast.Name)
                                and dec.func.value.id in ("router", "app", "api_router")
                            ):
                                has_resp_model = any(kw.arg == "response_model" for kw in dec.keywords)
                                if not has_resp_model:
                                    lineno = getattr(dec, "lineno", node.lineno)
                                    findings.append(
                                        FindingCandidate(
                                            rule_id="AEGIS-DBAPI-003",
                                            rule_version="1.0.0",
                                            agent_id=self.agent_id,
                                            classification=FindingClassification.INFORMATIONAL,
                                            verification_status=FindingVerificationStatus.HEURISTIC_UNVERIFIED,
                                            severity=FindingSeverity.LOW,
                                            confidence=0.75,
                                            title=f"GET route '{node.name}' omits explicit response_model",
                                            description="Omitting response_model can accidentally serialize unintended fields and weakens API contract enforcement.",
                                            evidence=extract_line_snippet(content, lineno),
                                            source_path=path,
                                            line_start=lineno,
                                            line_end=lineno,
                                            source_revision=rev,
                                            suggested_fix="Declare an explicit Pydantic response_model on the route decorator.",
                                        )
                                    )

        if migrations:
            seen_revs: dict[str, str] = {}
            all_revs = {m[1] for m in migrations}
            for path, mig_rev, down_rev, rev_line, content in sorted(migrations, key=lambda m: m[0]):
                if mig_rev in seen_revs:
                    findings.append(
                        FindingCandidate(
                            rule_id="AEGIS-DBAPI-002",
                            rule_version="1.0.0",
                            agent_id=self.agent_id,
                            classification=FindingClassification.PROBABLE_ISSUE,
                            verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                            severity=FindingSeverity.HIGH,
                            confidence=0.95,
                            title=f"Duplicate migration revision ID '{mig_rev}'",
                            description=f"Revision '{mig_rev}' is declared in both '{seen_revs[mig_rev]}' and '{path}'.",
                            evidence=extract_line_snippet(content, rev_line),
                            source_path=path,
                            line_start=rev_line,
                            line_end=rev_line,
                            source_revision=rev,
                            suggested_fix="Assign a unique revision ID and ensure a linear down_revision chain.",
                        )
                    )
                else:
                    seen_revs[mig_rev] = path

                if down_rev is not None and down_rev not in all_revs:
                    findings.append(
                        FindingCandidate(
                            rule_id="AEGIS-DBAPI-002",
                            rule_version="1.0.0",
                            agent_id=self.agent_id,
                            classification=FindingClassification.PROBABLE_ISSUE,
                            verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                            severity=FindingSeverity.HIGH,
                            confidence=0.95,
                            title=f"Broken migration down_revision '{down_rev}'",
                            description=f"Migration '{mig_rev}' references missing down_revision '{down_rev}'.",
                            evidence=extract_line_snippet(content, rev_line),
                            source_path=path,
                            line_start=rev_line,
                            line_end=rev_line,
                            source_revision=rev,
                            suggested_fix="Point down_revision to an existing parent migration revision ID.",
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
