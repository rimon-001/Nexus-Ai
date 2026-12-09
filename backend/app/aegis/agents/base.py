"""Core read-only repository view, strict FindingCandidate schema, and ReadOnlyAgent protocol."""
from dataclasses import dataclass
import fnmatch
from typing import Literal, Protocol, runtime_checkable
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.aegis.redactor import secret_redactor
from app.aegis.repo_access import RepoAccessError, RepoAccessProvider, RepoFileEntry
from app.schemas.aegis import (
    FindingClassification,
    FindingSeverity,
    FindingVerificationStatus,
)

EVIDENCE_MAX_CHARS = 500


@dataclass(frozen=True)
class RepoViewBudget:
    max_files_read: int = 250
    max_total_bytes_read: int = 4_194_304  # 4 MB per agent
    allowed_globs: tuple[str, ...] = ()


@dataclass(frozen=True)
class RepoViewStats:
    files_listed: int
    files_read: int
    bytes_read: int


class ReadOnlyRepoView:
    """Bounded, read-only proxy wrapping RepoAccessProvider for a single specialist agent.

    Never exposes root_path, raw Path objects, write operations, shell APIs, or DB access.
    """

    def __init__(
        self,
        provider: RepoAccessProvider,
        *,
        budget: RepoViewBudget | None = None,
        source_revision: str | None = None,
    ) -> None:
        self._provider = provider
        self._budget = budget or RepoViewBudget()
        self._source_revision = source_revision or provider.get_source_revision()
        self._listed_entries: list[RepoFileEntry] | None = None
        self._files_read = 0
        self._bytes_read = 0

    @property
    def source_revision(self) -> str:
        return self._source_revision

    @property
    def stats(self) -> RepoViewStats:
        return RepoViewStats(
            files_listed=len(self._listed_entries) if self._listed_entries is not None else 0,
            files_read=self._files_read,
            bytes_read=self._bytes_read,
        )

    def _matches_scope(self, rel_path: str) -> bool:
        if not self._budget.allowed_globs:
            return True
        name = rel_path.rsplit("/", 1)[-1]
        return any(
            fnmatch.fnmatch(rel_path, pat) or fnmatch.fnmatch(name, pat)
            for pat in self._budget.allowed_globs
        )

    def list_files(self) -> list[RepoFileEntry]:
        if self._listed_entries is None:
            raw = self._provider.list_files()
            filtered = [e for e in raw if self._matches_scope(e.relative_path)]
            filtered.sort(key=lambda e: e.relative_path)
            self._listed_entries = filtered
        return list(self._listed_entries)

    def read_file(self, relative_path: str) -> str:
        if (
            not relative_path
            or relative_path.startswith(("/", "\\"))
            or ".." in relative_path.replace("\\", "/").split("/")
        ):
            raise RepoAccessError("PATH_ESCAPE_DENIED", "Invalid or escaping path requested from ReadOnlyRepoView.")
        if not self._matches_scope(relative_path):
            raise RepoAccessError("SCOPE_DENIED", f"File is outside this agent's allowed scope: {relative_path}")
        if self._files_read >= self._budget.max_files_read:
            raise RepoAccessError("AGENT_FILE_BUDGET_EXCEEDED", "Agent per-run file read limit exceeded.")

        content = self._provider.read_file(relative_path)
        encoded_size = len(content.encode("utf-8"))
        if self._bytes_read + encoded_size > self._budget.max_total_bytes_read:
            raise RepoAccessError("AGENT_BYTE_BUDGET_EXCEEDED", "Agent per-run byte read limit exceeded.")

        self._files_read += 1
        self._bytes_read += encoded_size
        return content


class FindingCandidate(BaseModel):
    """Strict, evidence-backed finding candidate emitted by a deterministic specialist agent."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=128)
    rule_version: str = Field(min_length=1, max_length=32)
    agent_id: str = Field(min_length=1, max_length=64)
    classification: FindingClassification
    verification_status: FindingVerificationStatus = FindingVerificationStatus.DETERMINISTIC_VERIFIED
    severity: FindingSeverity
    confidence: float = Field(ge=0.0, le=1.0)
    title: str = Field(min_length=1, max_length=240)
    description: str = Field(min_length=1, max_length=2000)
    evidence: str = Field(min_length=1, max_length=EVIDENCE_MAX_CHARS)
    source_path: str = Field(min_length=1, max_length=1024)
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)
    source_revision: str = Field(min_length=1, max_length=128)
    suggested_fix: str = Field(min_length=1, max_length=2000)

    @field_validator("source_path")
    @classmethod
    def _validate_relative_source_path(cls, value: str) -> str:
        norm = value.replace("\\", "/").strip()
        if not norm or norm.startswith("/") or ".." in norm.split("/"):
            raise ValueError("source_path must be a safe repository-relative path.")
        return norm

    @field_validator("evidence")
    @classmethod
    def _redact_and_bound_evidence(cls, value: str) -> str:
        redacted = secret_redactor.redact(value.strip(), max_length=EVIDENCE_MAX_CHARS)
        if not redacted.text:
            raise ValueError("evidence must be non-empty.")
        return redacted.text

    @model_validator(mode="after")
    def _validate_invariants(self) -> "FindingCandidate":
        if self.line_start is not None and self.line_end is not None and self.line_end < self.line_start:
            raise ValueError("line_end must be greater than or equal to line_start.")
        if (
            self.classification == FindingClassification.CONFIRMED_VULNERABILITY
            and self.verification_status != FindingVerificationStatus.DETERMINISTIC_VERIFIED
        ):
            raise ValueError(
                "Heuristic or unverified observations cannot be classified as confirmed_vulnerability."
            )
        return self


class AgentDiagnostic(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=1, max_length=64)
    message: str = Field(min_length=1, max_length=EVIDENCE_MAX_CHARS)
    source_path: str | None = Field(default=None, max_length=1024)

    @field_validator("message")
    @classmethod
    def _redact_diagnostic_message(cls, value: str) -> str:
        redacted = secret_redactor.redact(value.strip(), max_length=EVIDENCE_MAX_CHARS)
        if not redacted.text:
            raise ValueError("diagnostic message must be non-empty.")
        return redacted.text


class AgentRunResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str
    status: Literal["completed", "failed"]
    source_revision: str
    findings: list[FindingCandidate] = Field(default_factory=list)
    diagnostics: list[AgentDiagnostic] = Field(default_factory=list)
    files_inspected: int = 0
    bytes_inspected: int = 0
    error_code: str | None = None


def sort_findings_deterministically(findings: list[FindingCandidate]) -> list[FindingCandidate]:
    return sorted(
        findings,
        key=lambda f: (
            f.source_path,
            f.line_start or 0,
            f.line_end or 0,
            f.rule_id,
            f.title,
        ),
    )


def sort_diagnostics_deterministically(diagnostics: list[AgentDiagnostic]) -> list[AgentDiagnostic]:
    return sorted(
        diagnostics,
        key=lambda d: (
            d.source_path or "",
            d.code,
            d.message,
        ),
    )


def extract_line_snippet(content: str, line_no: int | None) -> str:
    if not content:
        return "<empty>"
    lines = content.splitlines()
    if not lines:
        return "<empty>"
    if line_no is None or line_no < 1 or line_no > len(lines):
        return lines[0].strip()[:EVIDENCE_MAX_CHARS] or "<line>"
    return lines[line_no - 1].strip()[:EVIDENCE_MAX_CHARS] or f"<line {line_no}>"


@runtime_checkable
class ReadOnlyAgent(Protocol):
    agent_id: str
    allowed_globs: tuple[str, ...]

    def analyze(self, repo: ReadOnlyRepoView) -> AgentRunResult: ...
