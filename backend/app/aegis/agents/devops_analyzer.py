"""Deterministic read-only DevOps Analyzer specialist agent."""
import re

from app.aegis.agents.base import (
    AgentDiagnostic,
    AgentRunResult,
    FindingCandidate,
    ReadOnlyRepoView,
    sort_diagnostics_deterministically,
    sort_findings_deterministically,
)
from app.aegis.repo_access import RepoAccessError
from app.schemas.aegis import (
    FindingClassification,
    FindingSeverity,
    FindingVerificationStatus,
)

_FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", re.IGNORECASE)
_USER_RE = re.compile(r"^\s*USER\s+(\S+)", re.IGNORECASE)
_HEALTHCHECK_RE = re.compile(r"^\s*HEALTHCHECK\b", re.IGNORECASE)
_GHA_MUTABLE_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+@(?:main|master))\b")
_REQ_PKG_RE = re.compile(r"^[A-Za-z0-9_.\-]+(?:\[[A-Za-z0-9_,.\-]+\])?")


class DevopsAnalyzerAgent:
    agent_id = "devops_analyzer"
    allowed_globs: tuple[str, ...] = (
        "Dockerfile*",
        "docker-compose*.yml",
        "docker-compose*.yaml",
        "requirements*.txt",
        ".github/workflows/*.yml",
        ".github/workflows/*.yaml",
    )

    def analyze(self, repo: ReadOnlyRepoView) -> AgentRunResult:
        findings: list[FindingCandidate] = []
        diagnostics: list[AgentDiagnostic] = []
        rev = repo.source_revision

        for entry in repo.list_files():
            path = entry.relative_path
            name = path.rsplit("/", 1)[-1]
            try:
                content = repo.read_file(path)
            except RepoAccessError as exc:
                diagnostics.append(AgentDiagnostic(code=exc.code, message=str(exc), source_path=path))
                continue

            lines = content.splitlines()

            if name.startswith("Dockerfile"):
                self._analyze_dockerfile(path, lines, rev, findings)
            elif name.startswith("requirements") and name.endswith(".txt"):
                self._analyze_requirements(path, lines, rev, findings)
            elif ".github/workflows/" in path:
                self._analyze_workflow(path, lines, rev, findings)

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

    def _analyze_dockerfile(
        self, path: str, lines: list[str], rev: str, findings: list[FindingCandidate]
    ) -> None:
        first_from_line: int | None = None
        last_user: str | None = None
        has_healthcheck = False

        for idx, line in enumerate(lines, start=1):
            m_from = _FROM_RE.match(line)
            if m_from:
                if first_from_line is None:
                    first_from_line = idx
                image = m_from.group(1)
                if image.lower() != "scratch" and (image.endswith(":latest") or (":" not in image and "@" not in image)):
                    findings.append(
                        FindingCandidate(
                            rule_id="AEGIS-DEVOPS-002",
                            rule_version="1.0.0",
                            agent_id=self.agent_id,
                            classification=FindingClassification.PROBABLE_ISSUE,
                            verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                            severity=FindingSeverity.MEDIUM,
                            confidence=0.95,
                            title="Unpinned or ':latest' container base image",
                            description=f"Base image '{image}' is mutable and undermines reproducible builds.",
                            evidence=line.strip(),
                            source_path=path,
                            line_start=idx,
                            line_end=idx,
                            source_revision=rev,
                            suggested_fix="Pin the base image to an explicit version tag or immutable SHA-256 digest.",
                        )
                    )
            m_user = _USER_RE.match(line)
            if m_user:
                last_user = m_user.group(1).strip().lower()
            if _HEALTHCHECK_RE.match(line):
                has_healthcheck = True

        if first_from_line is not None:
            if last_user is None or last_user in ("root", "0", "0:0"):
                findings.append(
                    FindingCandidate(
                        rule_id="AEGIS-DEVOPS-001",
                        rule_version="1.0.0",
                        agent_id=self.agent_id,
                        classification=FindingClassification.PROBABLE_ISSUE,
                        verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                        severity=FindingSeverity.HIGH,
                        confidence=0.95,
                        title="Container runs as root user",
                        description="Dockerfile does not switch to a non-root USER, increasing container breakout impact.",
                        evidence=lines[first_from_line - 1].strip(),
                        source_path=path,
                        line_start=first_from_line,
                        line_end=first_from_line,
                        source_revision=rev,
                        suggested_fix="Create a dedicated unprivileged user and add 'USER <nonroot>' before ENTRYPOINT/CMD.",
                    )
                )
            if not has_healthcheck:
                findings.append(
                    FindingCandidate(
                        rule_id="AEGIS-DEVOPS-003",
                        rule_version="1.0.0",
                        agent_id=self.agent_id,
                        classification=FindingClassification.INFORMATIONAL,
                        verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                        severity=FindingSeverity.LOW,
                        confidence=0.9,
                        title="Dockerfile missing HEALTHCHECK instruction",
                        description="Without HEALTHCHECK, container orchestrators cannot detect wedged application processes.",
                        evidence=lines[first_from_line - 1].strip(),
                        source_path=path,
                        line_start=first_from_line,
                        line_end=first_from_line,
                        source_revision=rev,
                        suggested_fix="Add a HEALTHCHECK instruction probing the service liveness endpoint.",
                    )
                )

    def _analyze_requirements(
        self, path: str, lines: list[str], rev: str, findings: list[FindingCandidate]
    ) -> None:
        for idx, raw in enumerate(lines, start=1):
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith(("-", "--")):
                continue
            if _REQ_PKG_RE.match(line) and "==" not in line and "@" not in line:
                findings.append(
                    FindingCandidate(
                        rule_id="AEGIS-DEVOPS-004",
                        rule_version="1.0.0",
                        agent_id=self.agent_id,
                        classification=FindingClassification.PROBABLE_ISSUE,
                        verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                        severity=FindingSeverity.MEDIUM,
                        confidence=0.9,
                        title="Unpinned Python dependency in requirements file",
                        description=f"Dependency '{line}' is not pinned with '==', risking non-reproducible installs.",
                        evidence=line,
                        source_path=path,
                        line_start=idx,
                        line_end=idx,
                        source_revision=rev,
                        suggested_fix="Pin exact dependency versions using '==' (or a lockfile with hashes).",
                    )
                )

    def _analyze_workflow(
        self, path: str, lines: list[str], rev: str, findings: list[FindingCandidate]
    ) -> None:
        for idx, line in enumerate(lines, start=1):
            m = _GHA_MUTABLE_RE.match(line)
            if m:
                findings.append(
                    FindingCandidate(
                        rule_id="AEGIS-DEVOPS-005",
                        rule_version="1.0.0",
                        agent_id=self.agent_id,
                        classification=FindingClassification.PROBABLE_ISSUE,
                        verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                        severity=FindingSeverity.MEDIUM,
                        confidence=0.95,
                        title="GitHub Action pinned to mutable branch reference",
                        description=f"Workflow step uses '{m.group(1)}', which can change unexpectedly upstream.",
                        evidence=line.strip(),
                        source_path=path,
                        line_start=idx,
                        line_end=idx,
                        source_revision=rev,
                        suggested_fix="Pin third-party GitHub Actions to a full 40-character commit SHA.",
                    )
                )
