"""Specialist agent registry with immutable snapshot isolation, strict re-validation, and partial-run semantics."""
from typing import Any
from pydantic import BaseModel, ValidationError

from app.aegis.agents.architecture import ArchitectureAgent
from app.aegis.agents.base import (
    PARTIAL_BUDGET_DIAGNOSTIC_CODES,
    AgentDiagnostic,
    AgentRunResult,
    FindingCandidate,
    ImmutableRepoSnapshot,
    ReadOnlyAgent,
    ReadOnlyRepoView,
    RepoViewBudget,
    SnapshotConsistencyError,
    sort_diagnostics_deterministically,
    sort_findings_deterministically,
)
from app.aegis.agents.code_review import CodeReviewAgent
from app.aegis.agents.database_api import DatabaseApiAgent
from app.aegis.agents.devops_analyzer import DevopsAnalyzerAgent
from app.aegis.agents.qa_analyzer import QaAnalyzerAgent
from app.aegis.agents.security_auditor import SecurityAuditorAgent
from app.aegis.repo_access import RepoAccessProvider

_REDACTED_TEXT_FIELDS = ("title", "description", "evidence", "suggested_fix")


def _extract_untrusted_model_dict(obj: Any) -> dict[str, Any] | None:
    if not isinstance(obj, BaseModel):
        return None
    payload = dict(getattr(obj, "__dict__", {}))
    extras = getattr(obj, "model_extra", None)
    if isinstance(extras, dict):
        payload.update(extras)
    return payload


def _revalidate_and_check_provenance(
    agent: ReadOnlyAgent,
    view: ReadOnlyRepoView,
    raw_result: Any,
) -> tuple[list[FindingCandidate], list[AgentDiagnostic], list[AgentDiagnostic], str | None]:
    """Treat agent output as untrusted: re-validate every finding & diagnostic independently of model_construct()."""
    violations: list[AgentDiagnostic] = []
    validated_findings: list[FindingCandidate] = []
    validated_diagnostics: list[AgentDiagnostic] = []

    if not isinstance(raw_result, AgentRunResult):
        violations.append(
            AgentDiagnostic(
                code="PROVENANCE_VIOLATION",
                message="Agent returned a non-AgentRunResult object.",
            )
        )
        return [], [], violations, None

    raw_agent_id = getattr(raw_result, "agent_id", None)
    raw_status = getattr(raw_result, "status", None)
    raw_rev = getattr(raw_result, "source_revision", None)
    raw_findings = getattr(raw_result, "findings", None)
    raw_diags = getattr(raw_result, "diagnostics", None)

    if raw_agent_id != agent.agent_id:
        violations.append(
            AgentDiagnostic(
                code="PROVENANCE_VIOLATION",
                message="Agent returned a mismatched agent_id in AgentRunResult.",
            )
        )
    if raw_status not in ("completed", "partial", "failed"):
        violations.append(
            AgentDiagnostic(
                code="PROVENANCE_VIOLATION",
                message="Agent returned an invalid status in AgentRunResult.",
            )
        )
    if raw_rev != view.source_revision:
        violations.append(
            AgentDiagnostic(
                code="PROVENANCE_VIOLATION",
                message="Agent returned a source_revision that does not match the captured snapshot.",
            )
        )
    if not isinstance(raw_findings, list) or not isinstance(raw_diags, list):
        violations.append(
            AgentDiagnostic(
                code="PROVENANCE_VIOLATION",
                message="Agent returned malformed findings or diagnostics container.",
            )
        )
        return [], [], violations, None

    # Re-validate diagnostics independently (blocks AgentDiagnostic.model_construct bypasses)
    for raw_diag in raw_diags:
        diag_payload = _extract_untrusted_model_dict(raw_diag)
        if not isinstance(raw_diag, AgentDiagnostic) or diag_payload is None:
            violations.append(
                AgentDiagnostic(
                    code="PROVENANCE_VIOLATION",
                    message="Agent returned an invalid diagnostic object.",
                )
            )
            continue
        try:
            validated_diag = AgentDiagnostic.model_validate(diag_payload)
        except ValidationError:
            violations.append(
                AgentDiagnostic(
                    code="PROVENANCE_VIOLATION",
                    message="Agent diagnostic failed strict schema re-validation at registry boundary.",
                )
            )
            continue
        if isinstance(diag_payload.get("message"), str) and diag_payload["message"].strip() != validated_diag.message:
            violations.append(
                AgentDiagnostic(
                    code="PROVENANCE_VIOLATION",
                    message="Agent diagnostic bypassed mandatory redaction at construction.",
                )
            )
            continue
        validated_diagnostics.append(validated_diag)

    # Re-validate every finding independently (blocks FindingCandidate.model_construct bypasses)
    for raw_finding in raw_findings:
        finding_payload = _extract_untrusted_model_dict(raw_finding)
        if not isinstance(raw_finding, FindingCandidate) or finding_payload is None:
            violations.append(
                AgentDiagnostic(
                    code="PROVENANCE_VIOLATION",
                    message="Agent returned a non-FindingCandidate object.",
                )
            )
            continue
        try:
            validated = FindingCandidate.model_validate(finding_payload)
        except ValidationError:
            violations.append(
                AgentDiagnostic(
                    code="PROVENANCE_VIOLATION",
                    message="Finding failed strict schema re-validation at registry boundary.",
                )
            )
            continue

        # Reject model_construct() attempts that smuggled unredacted or unvalidated text past validators
        unredacted_bypass = any(
            isinstance(finding_payload.get(field), str)
            and finding_payload[field].strip() != getattr(validated, field)
            for field in _REDACTED_TEXT_FIELDS
        )
        if unredacted_bypass:
            violations.append(
                AgentDiagnostic(
                    code="PROVENANCE_VIOLATION",
                    message="Finding bypassed mandatory text redaction or length bounds at construction.",
                    source_path=validated.source_path,
                )
            )
            continue

        if validated.agent_id != agent.agent_id:
            violations.append(
                AgentDiagnostic(
                    code="PROVENANCE_VIOLATION",
                    message="Finding agent_id does not match executing agent.",
                    source_path=validated.source_path,
                )
            )
            continue
        if validated.source_revision != view.source_revision:
            violations.append(
                AgentDiagnostic(
                    code="PROVENANCE_VIOLATION",
                    message="Finding source_revision does not match the captured snapshot.",
                    source_path=validated.source_path,
                )
            )
            continue
        if not view.was_file_read(validated.source_path):
            violations.append(
                AgentDiagnostic(
                    code="PROVENANCE_VIOLATION",
                    message="Finding references a repository path that was never inspected by the agent.",
                    source_path=validated.source_path,
                )
            )
            continue
        max_lines = view.get_inspected_line_count(validated.source_path) or 1
        if validated.line_start is not None and (validated.line_start < 1 or validated.line_start > max_lines):
            violations.append(
                AgentDiagnostic(
                    code="PROVENANCE_VIOLATION",
                    message=f"Finding line_start ({validated.line_start}) is outside inspected file line bounds (1..{max_lines}).",
                    source_path=validated.source_path,
                )
            )
            continue
        if validated.line_end is not None and (validated.line_end < 1 or validated.line_end > max_lines):
            violations.append(
                AgentDiagnostic(
                    code="PROVENANCE_VIOLATION",
                    message=f"Finding line_end ({validated.line_end}) is outside inspected file line bounds (1..{max_lines}).",
                    source_path=validated.source_path,
                )
            )
            continue
        validated_findings.append(validated)

    return validated_findings, validated_diagnostics, violations, raw_status


class SpecialistAgentRegistry:
    def __init__(self) -> None:
        self._agents: dict[str, ReadOnlyAgent] = {}

    def register(self, agent: ReadOnlyAgent) -> None:
        self._agents[agent.agent_id] = agent

    def list_agent_ids(self) -> list[str]:
        return sorted(self._agents.keys())

    def get(self, agent_id: str) -> ReadOnlyAgent:
        if agent_id not in self._agents:
            raise KeyError(f"Unknown specialist agent: {agent_id}")
        return self._agents[agent_id]

    def _run_agent_on_snapshot(
        self,
        agent: ReadOnlyAgent,
        snapshot: ImmutableRepoSnapshot,
        *,
        max_files_listed: int,
        max_files_read: int,
        max_total_bytes_read: int,
    ) -> AgentRunResult:
        rev = snapshot.snapshot_revision
        view = ReadOnlyRepoView(
            snapshot,
            budget=RepoViewBudget(
                max_files_listed=max_files_listed,
                max_files_read=max_files_read,
                max_total_bytes_read=max_total_bytes_read,
                allowed_globs=agent.allowed_globs,
            ),
            source_revision=rev,
        )
        try:
            raw_result = agent.analyze(view)
        except Exception as exc:
            stats = view.stats
            return AgentRunResult(
                agent_id=agent.agent_id,
                status="failed",
                source_revision=rev,
                findings=[],
                diagnostics=[
                    AgentDiagnostic(
                        code="AGENT_EXECUTION_ERROR",
                        message=f"Specialist agent failed safely: {type(exc).__name__}",
                    )
                ],
                files_inspected=stats.files_read,
                bytes_inspected=stats.bytes_read,
                error_code="AGENT_EXECUTION_ERROR",
            )

        stats = view.stats
        validated_findings, validated_diags, violations, raw_status = _revalidate_and_check_provenance(
            agent, view, raw_result
        )

        extra_diags: list[AgentDiagnostic] = []
        existing_codes = {d.code for d in validated_diags}
        if view.listing_truncated and "AGENT_LISTING_TRUNCATED" not in existing_codes:
            extra_diags.append(
                AgentDiagnostic(
                    code="AGENT_LISTING_TRUNCATED",
                    message=f"Repository listing truncated to agent cap of {max_files_listed} files.",
                )
            )
        if view.file_budget_exhausted and "AGENT_FILE_BUDGET_EXCEEDED" not in existing_codes:
            extra_diags.append(
                AgentDiagnostic(
                    code="AGENT_FILE_BUDGET_EXCEEDED",
                    message=f"Agent reached per-run file read budget of {max_files_read} files.",
                )
            )
        if view.byte_budget_exhausted and "AGENT_BYTE_BUDGET_EXCEEDED" not in existing_codes:
            extra_diags.append(
                AgentDiagnostic(
                    code="AGENT_BYTE_BUDGET_EXCEEDED",
                    message=f"Agent reached per-run byte read budget of {max_total_bytes_read} bytes.",
                )
            )

        if violations:
            return AgentRunResult(
                agent_id=agent.agent_id,
                status="failed",
                source_revision=rev,
                findings=[],
                diagnostics=sort_diagnostics_deterministically(validated_diags + extra_diags + violations),
                files_inspected=stats.files_read,
                bytes_inspected=stats.bytes_read,
                error_code="PROVENANCE_VIOLATION",
            )

        combined_diags = sort_diagnostics_deterministically(validated_diags + extra_diags)
        if raw_status == "failed":
            raw_err = getattr(raw_result, "error_code", None)
            safe_err = raw_err if isinstance(raw_err, str) and raw_err else "AGENT_REPORTED_FAILURE"
            return AgentRunResult(
                agent_id=agent.agent_id,
                status="failed",
                source_revision=rev,
                findings=[],
                diagnostics=combined_diags,
                files_inspected=stats.files_read,
                bytes_inspected=stats.bytes_read,
                error_code=safe_err,
            )

        is_partial = (
            raw_status == "partial"
            or view.listing_truncated
            or view.file_budget_exhausted
            or view.byte_budget_exhausted
            or any(d.code in PARTIAL_BUDGET_DIAGNOSTIC_CODES for d in combined_diags)
        )
        final_status = "partial" if is_partial else "completed"

        return AgentRunResult(
            agent_id=agent.agent_id,
            status=final_status,
            source_revision=rev,
            findings=sort_findings_deterministically(validated_findings),
            diagnostics=combined_diags,
            files_inspected=stats.files_read,
            bytes_inspected=stats.bytes_read,
            error_code=None,
        )

    def run_agent(
        self,
        agent_id: str,
        provider: RepoAccessProvider,
        *,
        max_files_listed: int = 500,
        max_files_read: int = 250,
        max_total_bytes_read: int = 4_194_304,
    ) -> AgentRunResult:
        agent = self.get(agent_id)
        try:
            snapshot = ImmutableRepoSnapshot.capture(provider)
        except SnapshotConsistencyError as exc:
            return AgentRunResult(
                agent_id=agent.agent_id,
                status="failed",
                source_revision="inconsistent_snapshot",
                findings=[],
                diagnostics=[AgentDiagnostic(code=exc.code, message=str(exc))],
                files_inspected=0,
                bytes_inspected=0,
                error_code="SNAPSHOT_CONSISTENCY_ERROR",
            )

        result = self._run_agent_on_snapshot(
            agent,
            snapshot,
            max_files_listed=max_files_listed,
            max_files_read=max_files_read,
            max_total_bytes_read=max_total_bytes_read,
        )
        if not isinstance(provider, ImmutableRepoSnapshot) and snapshot.has_drifted_from(provider):
            drift_diag = AgentDiagnostic(
                code="REPOSITORY_CHANGED_DURING_ANALYSIS",
                message="Underlying repository changed while agent analyzed the frozen snapshot.",
            )
            result = result.model_copy(
                update={
                    "diagnostics": sort_diagnostics_deterministically(list(result.diagnostics) + [drift_diag])
                }
            )
        return result

    def run_selected(
        self,
        provider: RepoAccessProvider,
        agent_ids: list[str] | None = None,
        *,
        max_files_listed: int = 500,
        max_files_read: int = 250,
        max_total_bytes_read: int = 4_194_304,
    ) -> dict[str, AgentRunResult]:
        selected = sorted(agent_ids) if agent_ids is not None else self.list_agent_ids()
        agents = [self.get(aid) for aid in selected]

        try:
            snapshot = ImmutableRepoSnapshot.capture(provider)
        except SnapshotConsistencyError as exc:
            return {
                agent.agent_id: AgentRunResult(
                    agent_id=agent.agent_id,
                    status="failed",
                    source_revision="inconsistent_snapshot",
                    findings=[],
                    diagnostics=[AgentDiagnostic(code=exc.code, message=str(exc))],
                    files_inspected=0,
                    bytes_inspected=0,
                    error_code="SNAPSHOT_CONSISTENCY_ERROR",
                )
                for agent in agents
            }

        results: dict[str, AgentRunResult] = {}
        for agent in agents:
            results[agent.agent_id] = self._run_agent_on_snapshot(
                agent,
                snapshot,
                max_files_listed=max_files_listed,
                max_files_read=max_files_read,
                max_total_bytes_read=max_total_bytes_read,
            )

        if not isinstance(provider, ImmutableRepoSnapshot) and snapshot.has_drifted_from(provider):
            drift_diag = AgentDiagnostic(
                code="REPOSITORY_CHANGED_DURING_ANALYSIS",
                message="Underlying repository changed while agents analyzed the frozen snapshot.",
            )
            for aid, res in list(results.items()):
                results[aid] = res.model_copy(
                    update={
                        "diagnostics": sort_diagnostics_deterministically(list(res.diagnostics) + [drift_diag])
                    }
                )
        return results


def build_default_agent_registry() -> SpecialistAgentRegistry:
    reg = SpecialistAgentRegistry()
    for agent in (
        SecurityAuditorAgent(),
        CodeReviewAgent(),
        ArchitectureAgent(),
        DatabaseApiAgent(),
        QaAnalyzerAgent(),
        DevopsAnalyzerAgent(),
    ):
        reg.register(agent)
    return reg


default_agent_registry = build_default_agent_registry()
