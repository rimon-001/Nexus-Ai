"""Core immutable snapshot, bounded ReadOnlyRepoView, strict FindingCandidate, and ReadOnlyAgent protocol."""
from dataclasses import dataclass
import fnmatch
import hashlib
import re
from types import MappingProxyType
from typing import Any, Literal, Mapping, Protocol, get_args, runtime_checkable
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from pydantic_core import InitErrorDetails, PydanticCustomError

from app.aegis.redactor import RedactionError, secret_redactor
from app.aegis.repo_access import RepoAccessError, RepoAccessProvider, RepoFileEntry
from app.schemas.aegis import (
    FindingClassification,
    FindingSeverity,
    FindingVerificationStatus,
)

EVIDENCE_MAX_CHARS = 500
TITLE_MAX_CHARS = 240
DESCRIPTION_MAX_CHARS = 2000
SUGGESTED_FIX_MAX_CHARS = 2000

_RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,127}$")
_AGENT_ID_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_RULE_VERSION_RE = re.compile(r"^[0-9]+(?:\.[0-9]+){1,2}(?:[A-Za-z0-9.\-]*)?$")
_DIAG_CODE_RE = re.compile(r"^[A-Z0-9_]{1,64}$")

PARTIAL_BUDGET_DIAGNOSTIC_CODES: frozenset[str] = frozenset(
    {
        "AGENT_LISTING_TRUNCATED",
        "AGENT_FILE_BUDGET_EXCEEDED",
        "AGENT_BYTE_BUDGET_EXCEEDED",
        "SESSION_BYTE_LIMIT_EXCEEDED",
    }
)


UNKNOWN_FIELD_PLACEHOLDER = "<unknown_field>"

_STATIC_ERROR_MESSAGES: dict[str, str] = {
    "extra_forbidden": "Extra inputs are not permitted.",
    "json_invalid": "Invalid JSON payload.",
    "missing": "Field required.",
    "int_parsing": "Input should be a valid integer.",
    "float_parsing": "Input should be a valid number.",
    "string_type": "Input should be a valid string.",
    "greater_than_equal": "Input value is below the allowed minimum.",
    "less_than_equal": "Input value exceeds the allowed maximum.",
    "literal_error": "Input is not an allowed literal value.",
    "enum": "Input is not an allowed enum value.",
    "model_type": "Input should be a valid model instance.",
    "list_type": "Input should be a valid list.",
}


def _collect_known_fields(model_cls: type[BaseModel], _seen: set[type[BaseModel]] | None = None) -> frozenset[str]:
    """Recursively collect legitimate schema field names from model_cls and nested BaseModel types."""
    seen = _seen if _seen is not None else set()
    if model_cls in seen:
        return frozenset()
    seen.add(model_cls)
    names: set[str] = set(model_cls.model_fields.keys())

    def _walk_annotation(ann: Any) -> None:
        if isinstance(ann, type) and issubclass(ann, BaseModel):
            names.update(_collect_known_fields(ann, seen))
            return
        for arg in get_args(ann):
            _walk_annotation(arg)

    for field_info in model_cls.model_fields.values():
        _walk_annotation(field_info.annotation)
    return frozenset(names)


def _sanitize_error_text(err_type: str, raw_text: str) -> str:
    """Return a static or fail-closed sanitized validation message that cannot echo untrusted input."""
    if err_type in _STATIC_ERROR_MESSAGES:
        return _STATIC_ERROR_MESSAGES[err_type]
    if "Secret redaction failed" in raw_text:
        return "Secret redaction failed; raw content withheld."
    try:
        redacted = secret_redactor.redact(raw_text, max_length=200)
        return redacted.text or "Validation failed; input withheld."
    except Exception:
        return "Validation failed; raw input withheld."


def _sanitize_validation_error(
    model_name: str,
    exc: ValidationError,
    *,
    known_fields: frozenset[str],
) -> ValidationError:
    """Rebuild ValidationError without raw inputs or arbitrary unknown field names.

    Any location segment that is not an integer index or a legitimate known schema field
    name is unconditionally replaced with UNKNOWN_FIELD_PLACEHOLDER ("<unknown_field>").
    """
    line_errors: list[InitErrorDetails] = []
    for err in exc.errors(include_url=False, include_context=False, include_input=False):
        err_type = str(err.get("type") or "value_error")
        loc = err.get("loc") or ()
        safe_loc = tuple(
            item
            if (isinstance(item, int) and not isinstance(item, bool))
            or (isinstance(item, str) and item in known_fields)
            else UNKNOWN_FIELD_PLACEHOLDER
            for item in loc
        )
        safe_msg = _sanitize_error_text(err_type, str(err.get("msg") or "Validation failed."))
        line_errors.append(
            InitErrorDetails(
                type=PydanticCustomError(err_type, "{message}", {"message": safe_msg}),
                loc=safe_loc,
                input="[REDACTED_INPUT]",
            )
        )
    return ValidationError.from_exception_data(
        title=model_name,
        line_errors=line_errors,
        hide_input=True,
    )


class _SafeRedactedModel(BaseModel):
    """Base Pydantic model whose ValidationError never leaks raw input or unknown field names."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    def __init__(self, **data: Any) -> None:
        try:
            super().__init__(**data)
        except ValidationError as exc:
            raise _sanitize_validation_error(
                type(self).__name__,
                exc,
                known_fields=_collect_known_fields(type(self)),
            ) from None

    @classmethod
    def model_validate(cls, obj: Any, **kwargs: Any):  # type: ignore[override]
        try:
            return super().model_validate(obj, **kwargs)
        except ValidationError as exc:
            raise _sanitize_validation_error(
                cls.__name__,
                exc,
                known_fields=_collect_known_fields(cls),
            ) from None

    @classmethod
    def model_validate_json(cls, json_data: str | bytes | bytearray, **kwargs: Any):  # type: ignore[override]
        try:
            return super().model_validate_json(json_data, **kwargs)
        except ValidationError as exc:
            raise _sanitize_validation_error(
                cls.__name__,
                exc,
                known_fields=_collect_known_fields(cls),
            ) from None

    @classmethod
    def model_validate_strings(cls, obj: Any, **kwargs: Any):  # type: ignore[override]
        try:
            return super().model_validate_strings(obj, **kwargs)
        except ValidationError as exc:
            raise _sanitize_validation_error(
                cls.__name__,
                exc,
                known_fields=_collect_known_fields(cls),
            ) from None


class SnapshotConsistencyError(RuntimeError):
    """Raised when repository state changes during snapshot capture and consistency cannot be established."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class RepoViewBudget:
    max_files_listed: int = 500
    max_files_read: int = 250
    max_total_bytes_read: int = 4_194_304  # 4 MB per agent
    allowed_globs: tuple[str, ...] = ()


@dataclass(frozen=True)
class RepoViewStats:
    files_listed: int
    files_read: int
    bytes_read: int
    listing_truncated: bool = False
    file_budget_exhausted: bool = False
    byte_budget_exhausted: bool = False


class ImmutableRepoSnapshot:
    """Frozen in-memory repository snapshot captured once through RepoAccessProvider.

    Guarantees within the v0.6.1 read-only provider contract:
    - All agents in a run inspect the exact same frozen in-memory file bytes.
    - Snapshot identity (<base_revision>@snap:<digest>) binds findings to the captured
      content hash rather than equating Git HEAD with an immutable working tree.
    - Concurrent changes to revision, file manifest (added/removed paths or byte sizes),
      or mid-read file lengths during capture fail closed via SnapshotConsistencyError.

    Residual limitation (does NOT guarantee an OS-level atomic working-tree snapshot):
    - Because the v0.6.1 RepoAccessProvider exposes only list_files(), read_file(), and
      get_source_revision() without OS snapshots, inodes, or mtimes, a same-size in-place
      edit occurring after a file is read and before capture finishes cannot be detected
      without re-reading every file.
    - Acceptable for v0.6.2 read-only static analysis; stronger source verification
      (e.g., per-file content hash re-checks, Git tree/blob reads, or OS file metadata)
      is required before any v0.7 automated patching or write/repair workflow.
    """

    def __init__(
        self,
        *,
        base_revision: str,
        snapshot_revision: str,
        entries: tuple[RepoFileEntry, ...],
        files: Mapping[str, str],
        capture_errors: Mapping[str, tuple[str, str]],
    ) -> None:
        self._base_revision = base_revision
        self._snapshot_revision = snapshot_revision
        self._entries = entries
        self._files = MappingProxyType(dict(files))
        self._capture_errors = MappingProxyType(dict(capture_errors))

    @property
    def base_revision(self) -> str:
        return self._base_revision

    @property
    def snapshot_revision(self) -> str:
        return self._snapshot_revision

    @property
    def manifest(self) -> tuple[tuple[str, int], ...]:
        return tuple((e.relative_path, e.size_bytes) for e in self._entries)

    @classmethod
    def capture(cls, provider: RepoAccessProvider) -> "ImmutableRepoSnapshot":
        if isinstance(provider, ImmutableRepoSnapshot):
            return provider

        rev_before = provider.get_source_revision()
        entries_before = tuple(sorted(provider.list_files(), key=lambda e: e.relative_path))
        manifest_before = tuple((e.relative_path, e.size_bytes) for e in entries_before)

        files: dict[str, str] = {}
        capture_errors: dict[str, tuple[str, str]] = {}
        hasher = hashlib.sha256()
        hasher.update(f"rev:{rev_before}\n".encode("utf-8"))

        for entry in entries_before:
            try:
                content = provider.read_file(entry.relative_path)
            except RepoAccessError as exc:
                capture_errors[entry.relative_path] = (exc.code, str(exc))
                hasher.update(f"err:{entry.relative_path}:{exc.code}\n".encode("utf-8"))
                continue

            encoded = content.encode("utf-8")
            if "\ufffd" not in content and len(encoded) != entry.size_bytes:
                raise SnapshotConsistencyError(
                    "SNAPSHOT_CONTENT_CHANGED",
                    f"File size changed during snapshot capture: {entry.relative_path}",
                )
            files[entry.relative_path] = content
            file_digest = hashlib.sha256(encoded).hexdigest()
            hasher.update(f"file:{entry.relative_path}:{len(encoded)}:{file_digest}\n".encode("utf-8"))

        rev_after = provider.get_source_revision()
        if rev_after != rev_before:
            raise SnapshotConsistencyError(
                "SNAPSHOT_REVISION_CHANGED",
                "Repository revision changed during snapshot capture.",
            )

        entries_after = tuple(sorted(provider.list_files(), key=lambda e: e.relative_path))
        manifest_after = tuple((e.relative_path, e.size_bytes) for e in entries_after)
        if manifest_after != manifest_before:
            raise SnapshotConsistencyError(
                "SNAPSHOT_TREE_CHANGED",
                "Repository file listing or sizes changed during snapshot capture.",
            )

        digest = hasher.hexdigest()[:16]
        base_trimmed = rev_before[:96]
        snapshot_revision = f"{base_trimmed}@snap:{digest}"
        return cls(
            base_revision=rev_before,
            snapshot_revision=snapshot_revision,
            entries=entries_before,
            files=files,
            capture_errors=capture_errors,
        )

    def has_drifted_from(self, provider: RepoAccessProvider) -> bool:
        """Check whether detectable repository metadata drifted from this frozen snapshot.

        Distinction of guarantees:
        - Frozen in-memory snapshot consistency: agents always read the exact frozen bytes
          captured in this ImmutableRepoSnapshot and never mix pre-edit and post-edit content.
        - Detectable repository drift: returns True if provider.get_source_revision() changed
          or if the sorted (relative_path, size_bytes) manifest from provider.list_files()
          changed (file additions, deletions, renames, or size changes).
        - Undetectable same-size in-place edits: because the v0.6.1 RepoAccessProvider contract
          exposes only list_files(), read_file(), and get_source_revision() without OS-level
          atomic snapshots, inode metadata, or modification timestamps, same-size in-place file
          edits after capture are NOT detected by this check without re-reading every file.

        This method does not claim atomic working-tree snapshot guarantees. Stronger content
        verification (such as per-file hash re-reads or Git tree/blob verification) is required
        before any future automated patching or repository-repair workflow.
        """
        if isinstance(provider, ImmutableRepoSnapshot):
            return provider.snapshot_revision != self._snapshot_revision
        try:
            if provider.get_source_revision() != self._base_revision:
                return True
            current_manifest = tuple(
                (e.relative_path, e.size_bytes)
                for e in sorted(provider.list_files(), key=lambda e: e.relative_path)
            )
            return current_manifest != self.manifest
        except Exception:
            return True

    def list_files(self) -> list[RepoFileEntry]:
        return list(self._entries)

    def read_file(self, relative_path: str) -> str:
        if relative_path in self._capture_errors:
            code, msg = self._capture_errors[relative_path]
            raise RepoAccessError(code, msg)
        if relative_path not in self._files:
            raise RepoAccessError("FILE_NOT_FOUND", f"File not present in repository snapshot: {relative_path}")
        return self._files[relative_path]

    def get_source_revision(self) -> str:
        return self._snapshot_revision


def validate_safe_relative_path(relative_path: str) -> str:
    """Independently enforce safe repository-relative path rules at the ReadOnlyRepoView boundary."""
    if not isinstance(relative_path, str) or not relative_path:
        raise RepoAccessError("INVALID_PATH", "Relative path must be a non-empty string.")
    try:
        relative_path.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise RepoAccessError("INVALID_PATH_ENCODING", "Path contains invalid Unicode encoding.") from exc

    if "\x00" in relative_path or any(ord(ch) < 32 for ch in relative_path):
        raise RepoAccessError("INVALID_PATH_ENCODING", "Path contains control or NUL characters.")
    if relative_path.startswith(("/", "\\")):
        raise RepoAccessError("ABSOLUTE_PATH_DENIED", "Absolute paths are not allowed.")
    if "\\" in relative_path:
        raise RepoAccessError("PATH_ESCAPE_DENIED", "Backslashes are not permitted in repository-relative paths.")

    parts = relative_path.split("/")
    if ":" in parts[0]:
        raise RepoAccessError("ABSOLUTE_PATH_DENIED", "Drive-qualified paths are not allowed.")
    if any(part in ("", ".", "..") for part in parts):
        raise RepoAccessError("PATH_ESCAPE_DENIED", "Empty, '.', and '..' path segments are not allowed.")
    return "/".join(parts)


class ReadOnlyRepoView:
    """Bounded, read-only proxy wrapping RepoAccessProvider for a single specialist agent.

    Never exposes root_path, raw Path objects, write operations, shell APIs, or DB access.
    Tracks all successfully inspected files, line counts, and budget-exhaustion states.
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
        self._known_sizes: dict[str, int] = {}
        self._listing_truncated = False
        self._file_budget_exhausted = False
        self._byte_budget_exhausted = False
        self._files_read = 0
        self._bytes_read = 0
        self._inspected_line_counts: dict[str, int] = {}

    @property
    def source_revision(self) -> str:
        return self._source_revision

    @property
    def listing_truncated(self) -> bool:
        return self._listing_truncated

    @property
    def file_budget_exhausted(self) -> bool:
        return self._file_budget_exhausted

    @property
    def byte_budget_exhausted(self) -> bool:
        return self._byte_budget_exhausted

    @property
    def budget(self) -> RepoViewBudget:
        return self._budget

    @property
    def stats(self) -> RepoViewStats:
        return RepoViewStats(
            files_listed=len(self._listed_entries) if self._listed_entries is not None else 0,
            files_read=self._files_read,
            bytes_read=self._bytes_read,
            listing_truncated=self._listing_truncated,
            file_budget_exhausted=self._file_budget_exhausted,
            byte_budget_exhausted=self._byte_budget_exhausted,
        )

    def was_file_read(self, relative_path: str) -> bool:
        return relative_path in self._inspected_line_counts

    def get_inspected_line_count(self, relative_path: str) -> int | None:
        return self._inspected_line_counts.get(relative_path)

    def _matches_scope(self, rel_path: str) -> bool:
        if not self._budget.allowed_globs:
            return True
        name = rel_path.rsplit("/", 1)[-1]
        return any(
            fnmatch.fnmatch(rel_path, pat) or fnmatch.fnmatch(name, pat)
            for pat in self._budget.allowed_globs
        )

    def _ensure_listing(self) -> None:
        if self._listed_entries is not None:
            return
        raw = self._provider.list_files()
        sorted_raw = sorted(raw, key=lambda e: e.relative_path)
        capped: list[RepoFileEntry] = []
        truncated = False
        for entry in sorted_raw:
            if not self._matches_scope(entry.relative_path):
                continue
            self._known_sizes[entry.relative_path] = entry.size_bytes
            if len(capped) < self._budget.max_files_listed:
                capped.append(entry)
            else:
                truncated = True
                break
        self._listed_entries = capped
        self._listing_truncated = truncated

    def list_files(self) -> list[RepoFileEntry]:
        self._ensure_listing()
        return list(self._listed_entries or [])

    def read_file(self, relative_path: str) -> str:
        clean_path = validate_safe_relative_path(relative_path)
        if not self._matches_scope(clean_path):
            raise RepoAccessError("SCOPE_DENIED", f"File is outside this agent's allowed scope: {clean_path}")
        if self._files_read >= self._budget.max_files_read:
            self._file_budget_exhausted = True
            raise RepoAccessError("AGENT_FILE_BUDGET_EXCEEDED", "Agent per-run file read limit exceeded.")

        self._ensure_listing()
        known_size = self._known_sizes.get(clean_path)
        if known_size is not None and self._bytes_read + known_size > self._budget.max_total_bytes_read:
            self._byte_budget_exhausted = True
            raise RepoAccessError("AGENT_BYTE_BUDGET_EXCEEDED", "Agent per-run byte read limit exceeded.")

        content = self._provider.read_file(clean_path)
        encoded_size = len(content.encode("utf-8"))
        if self._bytes_read + encoded_size > self._budget.max_total_bytes_read:
            self._byte_budget_exhausted = True
            raise RepoAccessError("AGENT_BYTE_BUDGET_EXCEEDED", "Agent per-run byte read limit exceeded.")

        self._files_read += 1
        self._bytes_read += encoded_size
        self._inspected_line_counts[clean_path] = max(1, len(content.splitlines()))
        return content


def _redact_required_field(value: str, *, max_length: int, field_name: str) -> str:
    try:
        redacted = secret_redactor.redact(value.strip(), max_length=max_length)
    except RedactionError:
        raise ValueError(f"Secret redaction failed for {field_name}; raw content withheld.") from None
    except Exception:
        raise ValueError(f"Secret redaction failed for {field_name}; raw content withheld.") from None
    if not redacted.text:
        raise ValueError(f"{field_name} must be non-empty.")
    return redacted.text


class FindingCandidate(_SafeRedactedModel):
    """Strict, evidence-backed finding candidate emitted by a deterministic specialist agent."""

    rule_id: str = Field(min_length=1, max_length=128)
    rule_version: str = Field(min_length=1, max_length=32)
    agent_id: str = Field(min_length=1, max_length=64)
    classification: FindingClassification
    verification_status: FindingVerificationStatus = FindingVerificationStatus.DETERMINISTIC_VERIFIED
    severity: FindingSeverity
    confidence: float = Field(ge=0.0, le=1.0)
    title: str = Field(min_length=1, max_length=TITLE_MAX_CHARS)
    description: str = Field(min_length=1, max_length=DESCRIPTION_MAX_CHARS)
    evidence: str = Field(min_length=1, max_length=EVIDENCE_MAX_CHARS)
    source_path: str = Field(min_length=1, max_length=1024)
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)
    source_revision: str = Field(min_length=1, max_length=128)
    suggested_fix: str = Field(min_length=1, max_length=SUGGESTED_FIX_MAX_CHARS)

    @field_validator("rule_id")
    @classmethod
    def _validate_rule_id(cls, value: str) -> str:
        if not _RULE_ID_RE.match(value):
            raise ValueError("rule_id contains invalid characters.")
        return value

    @field_validator("agent_id")
    @classmethod
    def _validate_agent_id(cls, value: str) -> str:
        if not _AGENT_ID_RE.match(value):
            raise ValueError("agent_id contains invalid characters.")
        return value

    @field_validator("rule_version")
    @classmethod
    def _validate_rule_version(cls, value: str) -> str:
        if not _RULE_VERSION_RE.match(value):
            raise ValueError("rule_version must follow semver format (e.g. 1.0.0).")
        return value

    @field_validator("source_path")
    @classmethod
    def _validate_relative_source_path(cls, value: str) -> str:
        try:
            return validate_safe_relative_path(value.strip())
        except RepoAccessError as exc:
            raise ValueError(str(exc)) from None

    @field_validator("title")
    @classmethod
    def _redact_title(cls, value: str) -> str:
        return _redact_required_field(value, max_length=TITLE_MAX_CHARS, field_name="title")

    @field_validator("description")
    @classmethod
    def _redact_description(cls, value: str) -> str:
        return _redact_required_field(value, max_length=DESCRIPTION_MAX_CHARS, field_name="description")

    @field_validator("evidence")
    @classmethod
    def _redact_evidence(cls, value: str) -> str:
        return _redact_required_field(value, max_length=EVIDENCE_MAX_CHARS, field_name="evidence")

    @field_validator("suggested_fix")
    @classmethod
    def _redact_suggested_fix(cls, value: str) -> str:
        return _redact_required_field(value, max_length=SUGGESTED_FIX_MAX_CHARS, field_name="suggested_fix")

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


class AgentDiagnostic(_SafeRedactedModel):
    code: str = Field(min_length=1, max_length=64)
    message: str = Field(min_length=1, max_length=EVIDENCE_MAX_CHARS)
    source_path: str | None = Field(default=None, max_length=1024)

    @field_validator("code")
    @classmethod
    def _validate_code(cls, value: str) -> str:
        if not _DIAG_CODE_RE.match(value):
            raise ValueError("diagnostic code must be uppercase alphanumeric with underscores.")
        return value

    @field_validator("message")
    @classmethod
    def _redact_diagnostic_message(cls, value: str) -> str:
        return _redact_required_field(value, max_length=EVIDENCE_MAX_CHARS, field_name="message")

    @field_validator("source_path")
    @classmethod
    def _validate_optional_source_path(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return validate_safe_relative_path(value.strip())
        except RepoAccessError:
            return None


class AgentRunResult(_SafeRedactedModel):
    """Structured output of a specialist agent run.

    Status semantics:
    - "completed": All in-scope files were inspected without hitting listing, file, or byte caps.
    - "partial": Valid, provenance-verified findings were produced, but inspection was incomplete
      due to listing truncation or file/byte budget exhaustion (detailed in diagnostics).
    - "failed": Run failed closed due to an agent crash, provenance/schema violation, or
      snapshot consistency error; findings is always empty and error_code is populated.
    """

    agent_id: str
    status: Literal["completed", "partial", "failed"]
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
