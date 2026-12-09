"""Deterministic read-only Architecture specialist agent."""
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


def _path_to_module(path: str) -> str:
    trimmed = path[:-3] if path.endswith(".py") else path
    if trimmed.endswith("/__init__"):
        trimmed = trimmed[:-9]
    return trimmed.replace("/", ".")


def _is_test_path(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return path.startswith("tests/") or "/tests/" in path or name.startswith("test_") or name.endswith("_test.py")


class ArchitectureAgent:
    agent_id = "architecture"
    allowed_globs: tuple[str, ...] = ("*.py",)

    def analyze(self, repo: ReadOnlyRepoView) -> AgentRunResult:
        findings: list[FindingCandidate] = []
        diagnostics: list[AgentDiagnostic] = []
        rev = repo.source_revision

        module_to_path: dict[str, str] = {}
        module_content: dict[str, str] = {}
        imports_map: dict[str, list[tuple[str, int]]] = {}

        for entry in repo.list_files():
            path = entry.relative_path
            if _is_test_path(path):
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

            mod = _path_to_module(path)
            module_to_path[mod] = path
            module_content[mod] = content
            imp_list: list[tuple[str, int]] = []

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imp_list.append((alias.name, node.lineno))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imp_list.append((node.module, node.lineno))

            imports_map[mod] = imp_list

            lower_parts = set(path.lower().split("/"))
            if lower_parts & {"db", "models", "schemas"}:
                for target, lineno in imp_list:
                    target_parts = set(target.lower().split("."))
                    if target_parts & {"api", "routes"}:
                        findings.append(
                            FindingCandidate(
                                rule_id="AEGIS-ARCH-002",
                                rule_version="1.0.0",
                                agent_id=self.agent_id,
                                classification=FindingClassification.PROBABLE_ISSUE,
                                verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                                severity=FindingSeverity.MEDIUM,
                                confidence=0.9,
                                title="Layer boundary violation: data/schema layer imports API layer",
                                description=f"Module '{mod}' imports '{target}', inverting the dependency direction between data and API layers.",
                                evidence=extract_line_snippet(content, lineno),
                                source_path=path,
                                line_start=lineno,
                                line_end=lineno,
                                source_revision=rev,
                                suggested_fix="Move shared types into a lower-level domain/schema module so API routes depend on data layers, not vice versa.",
                            )
                        )

            distinct_imports = {t for t, _ in imp_list}
            line_count = len(content.splitlines())
            if len(distinct_imports) >= 15 and line_count >= 300:
                findings.append(
                    FindingCandidate(
                        rule_id="AEGIS-ARCH-003",
                        rule_version="1.0.0",
                        agent_id=self.agent_id,
                        classification=FindingClassification.INFORMATIONAL,
                        verification_status=FindingVerificationStatus.HEURISTIC_UNVERIFIED,
                        severity=FindingSeverity.LOW,
                        confidence=0.75,
                        title=f"High module coupling ({len(distinct_imports)} imports, {line_count} lines)",
                        description=f"Module '{mod}' imports {len(distinct_imports)} distinct modules across {line_count} lines.",
                        evidence=f"module={mod} imports={len(distinct_imports)} lines={line_count}",
                        source_path=path,
                        line_start=1,
                        line_end=1,
                        source_revision=rev,
                        suggested_fix="Consider splitting cohesive responsibilities into smaller, focused modules.",
                    )
                )

        adjacency: dict[str, list[tuple[str, int]]] = {}
        known_modules = set(module_to_path.keys())
        for mod in sorted(known_modules):
            edges: list[tuple[str, int]] = []
            seen_targets: set[str] = set()
            for target, lineno in imports_map.get(mod, []):
                matched = None
                if target in known_modules:
                    matched = target
                else:
                    for candidate in sorted(known_modules):
                        if candidate.endswith("." + target) or target.endswith("." + candidate):
                            matched = candidate
                            break
                if matched and matched != mod and matched not in seen_targets:
                    seen_targets.add(matched)
                    edges.append((matched, lineno))
            adjacency[mod] = sorted(edges, key=lambda item: item[0])

        reported_cycles: set[tuple[str, ...]] = set()
        for start in sorted(known_modules):
            stack: list[tuple[str, list[str], int | None]] = [(start, [start], None)]
            visited_local: set[str] = set()
            while stack:
                curr, path_nodes, first_lineno = stack.pop()
                for nxt, lineno in adjacency.get(curr, []):
                    edge_line = first_lineno if first_lineno is not None else lineno
                    if nxt == start and len(path_nodes) >= 2:
                        min_idx = path_nodes.index(min(path_nodes))
                        canon = tuple(path_nodes[min_idx:] + path_nodes[:min_idx])
                        if canon not in reported_cycles:
                            reported_cycles.add(canon)
                            rep_mod = canon[0]
                            rep_path = module_to_path[rep_mod]
                            rep_line = next(
                                (ln for t, ln in adjacency.get(rep_mod, []) if t == canon[1]),
                                edge_line,
                            )
                            cycle_str = " -> ".join(list(canon) + [canon[0]])
                            findings.append(
                                FindingCandidate(
                                    rule_id="AEGIS-ARCH-001",
                                    rule_version="1.0.0",
                                    agent_id=self.agent_id,
                                    classification=FindingClassification.PROBABLE_ISSUE,
                                    verification_status=FindingVerificationStatus.DETERMINISTIC_VERIFIED,
                                    severity=FindingSeverity.MEDIUM,
                                    confidence=0.95,
                                    title="Circular module import cycle detected",
                                    description=f"Static import graph contains a cycle: {cycle_str}.",
                                    evidence=extract_line_snippet(module_content[rep_mod], rep_line),
                                    source_path=rep_path,
                                    line_start=rep_line,
                                    line_end=rep_line,
                                    source_revision=rev,
                                    suggested_fix="Break the cycle by extracting shared interfaces/models into a separate leaf module.",
                                )
                            )
                    elif nxt not in path_nodes and nxt not in visited_local:
                        visited_local.add(nxt)
                        stack.append((nxt, path_nodes + [nxt], edge_line))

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
