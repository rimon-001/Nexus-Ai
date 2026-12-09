"""Specialist agent registry with immutable snapshot isolation and strict provenance enforcement."""
from app.aegis.agents.architecture import ArchitectureAgent
from app.aegis.agents.base import (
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


def _validate_provenance(
    agent: ReadOnlyAgent,
    view: ReadOnlyRepoView,
    result: AgentRunResult,
) -> list[AgentDiagnostic]:
    """Verify every finding references an actually read file, valid line bounds, and matching revision."""
    violations: list[AgentDiagnostic] = []
    if result.agent_id != agent.agent_id:
        violations.append(
            AgentDiagnostic(
                code="PROVENANCE_VIOLATION",
                message="Agent returned a mismatched agent_id in AgentRunResult.",
            )
        )
    if result.source_revision != view.source_revision:
        violations.append(
            AgentDiagnostic(
                code="PROVENANCE_VIOLATION",
                message="Agent returned a source_revision that does not match the captured snapshot.",
            )
        )

    for finding in result.findings:
        if not isinstance(finding, FindingCandidate):
            violations.append(
                AgentDiagnostic(
                    code="PROVENANCE_VIOLATION",
                    message="Agent returned a non-FindingCandidate object.",
                )
            )
            continue
        if finding.agent_id != agent.agent_id:
            violations.append(
                AgentDiagnostic(
                    code="PROVENANCE_VIOLATION",
                    message="Finding agent_id does not match executing agent.",
                    source_path=finding.source_path,
                )
            )
            continue
        if finding.source_revision != view.source_revision:
            violations.append(
                AgentDiagnostic(
                    code="PROVENANCE_VIOLATION",
                    message="Finding source_revision does not match the captured snapshot.",
                    source_path=finding.source_path,
                )
            )
            continue
        if not view.was_file_read(finding.source_path):
            violations.append(
                AgentDiagnostic(
                    code="PROVENANCE_VIOLATION",
                    message="Finding references a repository path that was never inspected by the agent.",
                    source_path=finding.source_path,
                )
            )
            continue
        max_lines = view.get_inspected_line_count(finding.source_path) or 1
        if finding.line_start is not None and (finding.line_start < 1 or finding.line_start > max_lines):
            violations.append(
                AgentDiagnostic(
                    code="PROVENANCE_VIOLATION",
                    message=f"Finding line_start ({finding.line_start}) is outside inspected file line bounds (1..{max_lines}).",
                    source_path=finding.source_path,
                )
            )
            continue
        if finding.line_end is not None and (finding.line_end < 1 or finding.line_end > max_lines):
            violations.append(
                AgentDiagnostic(
                    code="PROVENANCE_VIOLATION",
                    message=f"Finding line_end ({finding.line_end}) is outside inspected file line bounds (1..{max_lines}).",
                    source_path=finding.source_path,
                )
            )
            continue
    return violations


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
        extra_diags: list[AgentDiagnostic] = []
        if view.listing_truncated:
            extra_diags.append(
                AgentDiagnostic(
                    code="AGENT_LISTING_TRUNCATED",
                    message=f"Repository listing truncated to agent cap of {max_files_listed} files.",
                )
            )

        violations = _validate_provenance(agent, view, raw_result)
        if violations:
            # Fail-closed provenance policy: reject fabricated/invalid agent results entirely
            return AgentRunResult(
                agent_id=agent.agent_id,
                status="failed",
                source_revision=rev,
                findings=[],
                diagnostics=sort_diagnostics_deterministically(list(raw_result.diagnostics) + extra_diags + violations),
                files_inspected=stats.files_read,
                bytes_inspected=stats.bytes_read,
                error_code="PROVENANCE_VIOLATION",
            )

        return AgentRunResult(
            agent_id=agent.agent_id,
            status=raw_result.status,
            source_revision=rev,
            findings=sort_findings_deterministically(list(raw_result.findings)),
            diagnostics=sort_diagnostics_deterministically(list(raw_result.diagnostics) + extra_diags),
            files_inspected=stats.files_read,
            bytes_inspected=stats.bytes_read,
            error_code=raw_result.error_code,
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
