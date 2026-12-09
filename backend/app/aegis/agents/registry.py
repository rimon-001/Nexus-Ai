"""Specialist agent registry with independent per-agent ReadOnlyRepoView isolation."""
from app.aegis.agents.architecture import ArchitectureAgent
from app.aegis.agents.base import (
    AgentDiagnostic,
    AgentRunResult,
    ReadOnlyAgent,
    ReadOnlyRepoView,
    RepoViewBudget,
)
from app.aegis.agents.code_review import CodeReviewAgent
from app.aegis.agents.database_api import DatabaseApiAgent
from app.aegis.agents.devops_analyzer import DevopsAnalyzerAgent
from app.aegis.agents.qa_analyzer import QaAnalyzerAgent
from app.aegis.agents.security_auditor import SecurityAuditorAgent
from app.aegis.repo_access import RepoAccessProvider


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

    def run_agent(
        self,
        agent_id: str,
        provider: RepoAccessProvider,
        *,
        source_revision: str | None = None,
        max_files_read: int = 250,
        max_total_bytes_read: int = 4_194_304,
    ) -> AgentRunResult:
        agent = self.get(agent_id)
        rev = source_revision or provider.get_source_revision()
        view = ReadOnlyRepoView(
            provider,
            budget=RepoViewBudget(
                max_files_read=max_files_read,
                max_total_bytes_read=max_total_bytes_read,
                allowed_globs=agent.allowed_globs,
            ),
            source_revision=rev,
        )
        try:
            return agent.analyze(view)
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

    def run_selected(
        self,
        provider: RepoAccessProvider,
        agent_ids: list[str] | None = None,
        *,
        max_files_read: int = 250,
        max_total_bytes_read: int = 4_194_304,
    ) -> dict[str, AgentRunResult]:
        selected = sorted(agent_ids) if agent_ids is not None else self.list_agent_ids()
        rev = provider.get_source_revision()
        results: dict[str, AgentRunResult] = {}
        for aid in selected:
            results[aid] = self.run_agent(
                aid,
                provider,
                source_revision=rev,
                max_files_read=max_files_read,
                max_total_bytes_read=max_total_bytes_read,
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
