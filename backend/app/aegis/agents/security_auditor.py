"""Deterministic read-only Security Auditor specialist agent."""
import ast
import re

from app.aegis.agents.base import (
    AgentDiagnostic,
    AgentRunResult,
    FindingCandidate,
    ReadOnlyRepoView,
    extract_line_snippet,
    sort_diagnostics_deterministically,
    sort_findings_deterministically,
)
from app.aegis.redactor import secret_redactor
from app.aegis.repo_access import RepoAccessError
from app.schemas.aegis import (
    FindingClassification,
    FindingSeverity,
    FindingVerificationStatus,
)

_DEBUG_TRUE_RE = re.compile(r"^\s*DEBUG\s*=\s*True\b")
_WILDCARD_CORS_RE = re.compile(r'allow_origins\s*=\s*\[\s*["\']\*["\']\s*\]')
_ALLOW_CREDS_RE = re.compile(r"allow_credentials\s*=\s*True")
_TEXT_EXTENSIONS = (".py", ".js", ".ts", ".jsx", ".tsx", ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg")


def _get_call_name(node: ast.Call) -> tuple[str | None, str | None]:
    if isinstance(node.func, ast.Name):
        return None, node.func.id
    if isinstance(node.func, ast.Attribute):
        parent = node.func.value.id if isinstance(node.func.value, ast.Name) else None
        return parent, node.func.attr
    return None, None


def _is_dynamic_string(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


class SecurityAuditorAgent:
    agent_id = "security_auditor"
    allowed_globs: tuple[str, ...] = ()

    def analyze(self, repo: ReadOnlyRepoView) -> AgentRunResult:
        findings: list[FindingCandidate] = []
        diagnostics: list[AgentDiagnostic] = []
        rev = repo.source_revision

        for entry in repo.list_files():
            path = entry.relative_path
            if not path.endswith(_TEXT_EXTENSIONS):
                continue
            try:
                content = repo.read_file(path)
            except RepoAccessError as exc:
                diagnostics.append(AgentDiagnostic(code=exc.code, message=str(exc), source_path=path))
                continue

            lines = content.splitlines()
            for idx, line in enumerate(lines, start=1):
                red = secret_redactor.redact(line)
                if red.redacted_count > 0:
                    findings.append(
                        FindingCandidate(
                            rule_id="AEGIS-SEC-005",
                            rule_version="1.0.0",
                            agent_id=self.agent_id,
                            classification=FindingClassification.PROBABLE_ISSUE,
                            verification_status=FindingVerificationStatus.HEURISTIC_UNVERIFIED,
                            severity=FindingSeverity.HIGH,
                            confidence=0.85,
                            title="Potential hardcoded secret or credential detected",
                            description=f"Matched secret redaction pattern(s): {', '.join(red.matched_rules)}.",
                            evidence=red.text.strip(),
                            source_path=path,
                            line_start=idx,
                            line_end=idx,
                            source_revision=rev,
                            suggested_fix="Remove hardcoded credentials from source control, rotate the exposed secret, and load via environment variables.",
                        )
                    )
                if _DEBUG_TRUE_RE.search(line):
                    findings.append(
                        FindingCandidate(
                            rule_id="AEGIS-SEC-006",
                            rule_version="1.0.0",
                            agent_id=self.agent_id,
                            classification=FindingClassification.PROBABLE_ISSUE,
                            verification_status=FindingVerificationStatus.HEURISTIC_UNVERIFIED,
                            severity=FindingSeverity.MEDIUM,
                            confidence=0.7,
                            title="Debug mode enabled in configuration",
                            description="DEBUG=True may expose stack traces or internal state if deployed to production.",
                            evidence=line.strip(),
                            source_path=path,
                            line_start=idx,
                            line_end=idx,
                            source_revision=rev,
                            suggested_fix="Default DEBUG to False and enable only through an explicit local development environment variable.",
                        )
                    )

            if _WILDCARD_CORS_RE.search(content) and _ALLOW_CREDS_RE.search(content):
                cors_line = next((i for i, ln in enumerate(lines, 1) if _WILDCARD_CORS_RE.search(ln)), 1)
                findings.append(
                    FindingCandidate(
                        rule_id="AEGIS-SEC-007",
                        rule_version="1.0.0",
                        agent_id=self.agent_id,
                        classification=FindingClassification.PROBABLE_ISSUE,
                        verification_status=FindingVerificationStatus.HEURISTIC_UNVERIFIED,
                        severity=FindingSeverity.HIGH,
                        confidence=0.85,
                        title="Wildcard CORS origin combined with allow_credentials=True",
                        description="Permitting '*' origins with credentials weakens cross-origin isolation.",
                        evidence=extract_line_snippet(content, cors_line),
                        source_path=path,
                        line_start=cors_line,
                        line_end=cors_line,
                        source_revision=rev,
                        suggested_fix="Restrict allow_origins to an explicit allowlist of trusted origins when allow_credentials=True.",
                    )
                )

            if not path.endswith(".py"):
                continue

            try:
                tree = ast.parse(content, filename=path)
            except SyntaxError as exc:
                diagnostics.append(
                    AgentDiagnostic(code="SYNTAX_ERROR", message=f"Python parse error: {exc.msg}", source_path=path)
                )
                continue

            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                parent, name = _get_call_name(node)
                lineno = getattr(node, "lineno", None)
                end_lineno = getattr(node, "end_lineno", lineno)

                if parent is None and name in ("eval", "exec"):
                    findings.append(
                        FindingCandidate(
                            rule_id="AEGIS-SEC-001",
                            rule_version="1.0.0",
                            agent_id=self.agent_id,
                            classification=FindingClassification.CONFIRMED_VULNERABILITY,
                            verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                            severity=FindingSeverity.HIGH,
                            confidence=0.95,
                            title=f"Dangerous dynamic code execution via {name}()",
                            description=f"Calling {name}() executes arbitrary Python code and creates a severe code-injection risk.",
                            evidence=extract_line_snippet(content, lineno),
                            source_path=path,
                            line_start=lineno,
                            line_end=end_lineno,
                            source_revision=rev,
                            suggested_fix=f"Replace {name}() with safe parsing (e.g., ast.literal_eval or explicit dispatch).",
                        )
                    )

                shell_true = any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                )
                if (parent == "os" and name == "system") or (parent == "subprocess" and shell_true):
                    findings.append(
                        FindingCandidate(
                            rule_id="AEGIS-SEC-002",
                            rule_version="1.0.0",
                            agent_id=self.agent_id,
                            classification=FindingClassification.CONFIRMED_VULNERABILITY,
                            verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                            severity=FindingSeverity.HIGH,
                            confidence=0.95,
                            title="Shell command execution sink detected",
                            description="Executing commands through a shell enables OS command injection if any argument is untrusted.",
                            evidence=extract_line_snippet(content, lineno),
                            source_path=path,
                            line_start=lineno,
                            line_end=end_lineno,
                            source_revision=rev,
                            suggested_fix="Avoid shell invocation; use argument lists with shell=False and strict allowlisting.",
                        )
                    )

                if parent == "pickle" and name in ("load", "loads"):
                    findings.append(
                        FindingCandidate(
                            rule_id="AEGIS-SEC-003",
                            rule_version="1.0.0",
                            agent_id=self.agent_id,
                            classification=FindingClassification.CONFIRMED_VULNERABILITY,
                            verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                            severity=FindingSeverity.HIGH,
                            confidence=0.95,
                            title=f"Unsafe deserialization via pickle.{name}()",
                            description="Deserializing untrusted data with pickle can execute arbitrary code.",
                            evidence=extract_line_snippet(content, lineno),
                            source_path=path,
                            line_start=lineno,
                            line_end=end_lineno,
                            source_revision=rev,
                            suggested_fix="Use JSON or a schema-validated serialization format instead of pickle.",
                        )
                    )

                if name == "execute" and node.args and _is_dynamic_string(node.args[0]):
                    findings.append(
                        FindingCandidate(
                            rule_id="AEGIS-SEC-004",
                            rule_version="1.0.0",
                            agent_id=self.agent_id,
                            classification=FindingClassification.PROBABLE_ISSUE,
                            verification_status=FindingVerificationStatus.HEURISTIC_UNVERIFIED,
                            severity=FindingSeverity.HIGH,
                            confidence=0.85,
                            title="Possible SQL injection via dynamically constructed query",
                            description="Query passed to .execute() uses string formatting or concatenation instead of bound parameters.",
                            evidence=extract_line_snippet(content, lineno),
                            source_path=path,
                            line_start=lineno,
                            line_end=end_lineno,
                            source_revision=rev,
                            suggested_fix="Use parameterized queries with bound placeholders rather than f-strings or concatenation.",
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
