"""Aegis Stage B2.1 audit execution service: atomic dedup, worker leasing, fencing, and cooperative cancellation.

Concurrency & isolation invariants:
- Active-session deduplication is enforced atomically by the partial unique index
  `uq_audit_sessions_active_dedup` (`WHERE status IN ('queued', 'running')`).
- No database transaction is held open while capturing repository snapshots or running
  read-only specialist agents.
- Worker threads never receive an AsyncSession, DB connection, or persistence handle.
- Cooperative cancellation uses a `threading.Event` checked before snapshot capture and
  between `SpecialistAgentRegistry.run_agent()` calls; Python threads are not forcibly killed,
  and strict database worker/lease fencing prevents late threads from mutating DB state.
"""
import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import threading
import uuid
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.aegis.agents.base import (
    AgentDiagnostic,
    AgentRunResult,
    ImmutableRepoSnapshot,
    SnapshotConsistencyError,
    sort_diagnostics_deterministically,
)
from app.aegis.agents.registry import SpecialistAgentRegistry, build_default_agent_registry
from app.aegis.persistence import AuditPersistenceService, PersistenceError
from app.aegis.repo_access import LocalRepoReader, RepoAccessError, RepoLimits
from app.db.models.aegis import AuditSession, EngineeringProject
from app.schemas.aegis import (
    AccessMode,
    AnalysisMode,
    AuditBudgetConfig,
    AuditSessionStatus,
)

MAX_EXECUTION_ATTEMPTS = 2
DEFAULT_LEASE_SECONDS = 300
DEFAULT_TIMEOUT_SECONDS = 120.0

_TERMINAL_SESSION_STATUSES: frozenset[str] = frozenset(
    {
        AuditSessionStatus.COMPLETED.value,
        AuditSessionStatus.PARTIALLY_COMPLETED.value,
        AuditSessionStatus.FAILED.value,
        AuditSessionStatus.CANCELLED.value,
        AuditSessionStatus.TIMED_OUT.value,
    }
)


class ExecutionError(RuntimeError):
    """Fail-closed execution lifecycle error with safe error code."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def compute_session_dedup_key(
    *,
    project_id: str,
    analysis_mode: AnalysisMode,
    selected_agents: list[str],
) -> str:
    canonical = f"{project_id}:{analysis_mode.value}:{','.join(sorted(selected_agents))}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _is_active_dedup_integrity_error(exc: IntegrityError) -> bool:
    """Return True ONLY when the IntegrityError was caused by uq_audit_sessions_active_dedup."""
    orig = getattr(exc, "orig", None)
    diag = getattr(orig, "diag", None)
    if diag is not None and getattr(diag, "constraint_name", None) == "uq_audit_sessions_active_dedup":
        return True

    msg = str(orig) if orig is not None else str(exc)
    if "uq_audit_sessions_active_dedup" in msg:
        return True
    if "UNIQUE constraint failed: audit_sessions.project_id, audit_sessions.dedup_key" in msg:
        return True
    return False


def _run_agents_in_worker_thread(
    *,
    root_path: str,
    excluded_globs: list[str],
    selected_agents: list[str],
    budget: AuditBudgetConfig,
    registry: SpecialistAgentRegistry,
    cancel_event: threading.Event,
) -> tuple[bool, str | None, str | None, dict[str, AgentRunResult]]:
    """Run read-only snapshot capture and specialist agents in a thread with zero DB access.

    Returns: (was_cancelled, snapshot_id, base_revision, results_by_agent)
    """
    if cancel_event.is_set():
        return True, None, None, {}

    limits = RepoLimits(
        max_files=budget.max_files_listed,
        max_total_bytes=budget.max_total_bytes_read,
    )
    reader = LocalRepoReader(root_path, extra_excluded_globs=excluded_globs, limits=limits)

    if cancel_event.is_set():
        return True, None, None, {}

    snapshot = ImmutableRepoSnapshot.capture(reader)
    snapshot_id = snapshot.get_source_revision()
    base_revision = snapshot_id.split("@snap:", 1)[0]

    results: dict[str, AgentRunResult] = {}
    for agent_id in sorted(selected_agents):
        if cancel_event.is_set():
            return True, snapshot_id, base_revision, {}
        results[agent_id] = registry.run_agent(
            agent_id,
            snapshot,
            max_files_listed=budget.max_files_listed,
            max_files_read=budget.max_files_read,
            max_total_bytes_read=budget.max_total_bytes_read,
        )

    if cancel_event.is_set():
        return True, snapshot_id, base_revision, {}

    if snapshot.has_drifted_from(reader):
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

    return False, snapshot_id, base_revision, results


class AuditExecutionService:
    """Lifecycle, concurrency, leasing, and read-only execution coordinator for Aegis audits."""

    def __init__(
        self,
        *,
        registry: SpecialistAgentRegistry | None = None,
        persistence: AuditPersistenceService | None = None,
    ) -> None:
        self._registry = registry or build_default_agent_registry()
        self._persistence = persistence or AuditPersistenceService()

    async def create_session(
        self,
        db: AsyncSession,
        *,
        user_id: str,
        project_id: str,
        selected_agents: list[str] | None = None,
        analysis_mode: AnalysisMode = AnalysisMode.DETERMINISTIC_LOCAL,
        budget: AuditBudgetConfig | None = None,
    ) -> AuditSession:
        """Create a queued audit session with DB-enforced active-session deduplication."""
        if analysis_mode != AnalysisMode.DETERMINISTIC_LOCAL:
            raise ExecutionError(
                "UNSUPPORTED_ANALYSIS_MODE",
                "Only deterministic_local analysis mode is permitted in Stage B2.1.",
            )

        proj_res = await db.execute(
            select(EngineeringProject).where(
                EngineeringProject.id == project_id,
                EngineeringProject.user_id == user_id,
            )
        )
        project = proj_res.scalar_one_or_none()
        if project is None:
            raise ExecutionError("PROJECT_NOT_FOUND", "Project not found for authenticated owner.")
        if project.access_mode != AccessMode.LOCAL_FS.value:
            raise ExecutionError(
                "UNSUPPORTED_ACCESS_MODE",
                "Only local_fs repository access mode is permitted in Stage B2.1.",
            )

        available_agents = set(self._registry.list_agent_ids())
        chosen_agents = sorted(set(selected_agents)) if selected_agents is not None else sorted(available_agents)
        if not chosen_agents:
            raise ExecutionError("EMPTY_SELECTED_AGENTS", "At least one specialist agent must be selected.")
        unknown = set(chosen_agents) - available_agents
        if unknown:
            raise ExecutionError("INVALID_AGENT_ID", "One or more selected specialist agents are unknown.")

        validated_budget = budget or AuditBudgetConfig()
        dedup_key = compute_session_dedup_key(
            project_id=project.id,
            analysis_mode=analysis_mode,
            selected_agents=chosen_agents,
        )
        now = _utc_now()
        session = AuditSession(
            project_id=project.id,
            user_id=user_id,
            analysis_mode=analysis_mode.value,
            selected_agents_json=chosen_agents,
            audit_config_json=validated_budget.model_dump(),
            status=AuditSessionStatus.QUEUED.value,
            dedup_key=dedup_key,
            attempt_count=0,
            created_at=now,
            updated_at=now,
        )
        db.add(session)
        try:
            await db.commit()
        except IntegrityError as exc:
            await db.rollback()
            if _is_active_dedup_integrity_error(exc):
                raise ExecutionError(
                    "ACTIVE_AUDIT_EXISTS",
                    "An active queued or running audit session already exists for this project configuration.",
                ) from None
            raise ExecutionError(
                "SESSION_INTEGRITY_ERROR",
                "Database integrity constraint violated while creating audit session.",
            ) from None

        await db.refresh(session)
        return session

    async def claim_session(
        self,
        db: AsyncSession,
        *,
        user_id: str,
        session_id: str,
        worker_id: str | None = None,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
        now: datetime | None = None,
    ) -> tuple[AuditSession, str]:
        """Atomically claim a queued session for execution."""
        if lease_seconds <= 0:
            raise ExecutionError("INVALID_LEASE_SECONDS", "lease_seconds must be positive.")
        wid = worker_id or f"worker-{uuid.uuid4().hex[:12]}"
        ts = _as_utc(now) if now is not None else _utc_now()
        lease_exp = ts + timedelta(seconds=lease_seconds)

        res = await db.execute(
            update(AuditSession).execution_options(synchronize_session=False)
            .where(
                AuditSession.id == session_id,
                AuditSession.user_id == user_id,
                AuditSession.status == AuditSessionStatus.QUEUED.value,
                AuditSession.cancel_requested_at.is_(None),
            )
            .values(
                status=AuditSessionStatus.RUNNING.value,
                worker_id=wid,
                attempt_count=1,
                lease_expires_at=lease_exp,
                started_at=ts,
                updated_at=ts,
            )
        )
        if res.rowcount != 1:
            await db.rollback()
            raise ExecutionError(
                "SESSION_NOT_CLAIMABLE",
                "Audit session not found, unauthorized, already claimed, or cancelled.",
            )
        await db.commit()
        session = (
            await db.execute(
                select(AuditSession).execution_options(populate_existing=True).where(
                    AuditSession.id == session_id,
                    AuditSession.user_id == user_id,
                )
            )
        ).scalar_one()
        return session, wid

    async def reclaim_expired_session(
        self,
        db: AsyncSession,
        *,
        user_id: str,
        session_id: str,
        worker_id: str | None = None,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
        now: datetime | None = None,
    ) -> tuple[AuditSession, str]:
        """Atomically reclaim an expired running session if attempts remain and cancel was not requested."""
        if lease_seconds <= 0:
            raise ExecutionError("INVALID_LEASE_SECONDS", "lease_seconds must be positive.")
        wid = worker_id or f"worker-{uuid.uuid4().hex[:12]}"
        ts = _as_utc(now) if now is not None else _utc_now()
        lease_exp = ts + timedelta(seconds=lease_seconds)

        res = await db.execute(
            update(AuditSession).execution_options(synchronize_session=False)
            .where(
                AuditSession.id == session_id,
                AuditSession.user_id == user_id,
                AuditSession.status == AuditSessionStatus.RUNNING.value,
                AuditSession.lease_expires_at.is_not(None),
                AuditSession.lease_expires_at <= ts,
                AuditSession.cancel_requested_at.is_(None),
                AuditSession.attempt_count < MAX_EXECUTION_ATTEMPTS,
            )
            .values(
                worker_id=wid,
                attempt_count=AuditSession.attempt_count + 1,
                lease_expires_at=lease_exp,
                updated_at=ts,
            )
        )
        if res.rowcount != 1:
            await db.rollback()
            raise ExecutionError(
                "SESSION_NOT_RECLAIMABLE",
                "Session is not expired, has pending cancellation, exceeded max attempts, or is unauthorized.",
            )
        await db.commit()
        session = (
            await db.execute(
                select(AuditSession).execution_options(populate_existing=True).where(
                    AuditSession.id == session_id,
                    AuditSession.user_id == user_id,
                )
            )
        ).scalar_one()
        return session, wid

    async def expire_stale_session(
        self,
        db: AsyncSession,
        *,
        user_id: str,
        session_id: str,
        now: datetime | None = None,
    ) -> AuditSession:
        """Finalize an expired running session as timed_out once max attempts are exhausted."""
        ts = _as_utc(now) if now is not None else _utc_now()
        res = await db.execute(
            update(AuditSession).execution_options(synchronize_session=False)
            .where(
                AuditSession.id == session_id,
                AuditSession.user_id == user_id,
                AuditSession.status == AuditSessionStatus.RUNNING.value,
                AuditSession.lease_expires_at.is_not(None),
                AuditSession.lease_expires_at <= ts,
                AuditSession.cancel_requested_at.is_(None),
                AuditSession.attempt_count >= MAX_EXECUTION_ATTEMPTS,
            )
            .values(
                status=AuditSessionStatus.TIMED_OUT.value,
                error_code="LEASE_EXPIRED",
                completed_at=ts,
                updated_at=ts,
            )
        )
        if res.rowcount != 1:
            await db.rollback()
            raise ExecutionError(
                "SESSION_NOT_EXPIRABLE",
                "Session is not eligible for lease-expiry timeout finalization.",
            )
        await db.commit()
        return (
            await db.execute(
                select(AuditSession).execution_options(populate_existing=True).where(
                    AuditSession.id == session_id,
                    AuditSession.user_id == user_id,
                )
            )
        ).scalar_one()

    async def request_cancel(
        self,
        db: AsyncSession,
        *,
        user_id: str,
        session_id: str,
        now: datetime | None = None,
    ) -> AuditSession:
        """Cancel a queued session immediately or record cancel_requested_at on a running session."""
        ts = _as_utc(now) if now is not None else _utc_now()
        sess = (
            await db.execute(
                select(AuditSession).execution_options(populate_existing=True).where(
                    AuditSession.id == session_id,
                    AuditSession.user_id == user_id,
                )
            )
        ).scalar_one_or_none()
        if sess is None:
            raise ExecutionError("SESSION_NOT_FOUND", "Audit session not found for authenticated owner.")
        if sess.status in _TERMINAL_SESSION_STATUSES:
            raise ExecutionError(
                "SESSION_ALREADY_TERMINAL",
                f"Cannot cancel audit session already in terminal status '{sess.status}'.",
            )

        if sess.status == AuditSessionStatus.QUEUED.value:
            res = await db.execute(
                update(AuditSession).execution_options(synchronize_session=False)
                .where(
                    AuditSession.id == session_id,
                    AuditSession.user_id == user_id,
                    AuditSession.status == AuditSessionStatus.QUEUED.value,
                )
                .values(
                    status=AuditSessionStatus.CANCELLED.value,
                    cancel_requested_at=ts,
                    completed_at=ts,
                    updated_at=ts,
                )
            )
            if res.rowcount != 1:
                await db.rollback()
                refreshed = (
                    await db.execute(
                        select(AuditSession).execution_options(populate_existing=True).where(
                            AuditSession.id == session_id,
                            AuditSession.user_id == user_id,
                        )
                    )
                ).scalar_one_or_none()
                if refreshed is None:
                    raise ExecutionError("SESSION_NOT_FOUND", "Audit session not found for authenticated owner.")
                if refreshed.status in _TERMINAL_SESSION_STATUSES:
                    raise ExecutionError(
                        "SESSION_ALREADY_TERMINAL",
                        f"Cannot cancel audit session already in terminal status '{refreshed.status}'.",
                    )
                raise ExecutionError("SESSION_STATE_CONFLICT", "Audit session state changed concurrently.")
            await db.commit()
        else:
            res = await db.execute(
                update(AuditSession).execution_options(synchronize_session=False)
                .where(
                    AuditSession.id == session_id,
                    AuditSession.user_id == user_id,
                    AuditSession.status == AuditSessionStatus.RUNNING.value,
                    AuditSession.cancel_requested_at.is_(None),
                )
                .values(
                    cancel_requested_at=ts,
                    updated_at=ts,
                )
            )
            if res.rowcount == 1:
                await db.commit()
            else:
                await db.rollback()
                refreshed = (
                    await db.execute(
                        select(AuditSession).execution_options(populate_existing=True).where(
                            AuditSession.id == session_id,
                            AuditSession.user_id == user_id,
                        )
                    )
                ).scalar_one_or_none()
                if refreshed is None:
                    raise ExecutionError("SESSION_NOT_FOUND", "Audit session not found for authenticated owner.")
                if refreshed.status in _TERMINAL_SESSION_STATUSES:
                    raise ExecutionError(
                        "SESSION_ALREADY_TERMINAL",
                        f"Cannot cancel audit session already in terminal status '{refreshed.status}'.",
                    )
                if (
                    refreshed.status == AuditSessionStatus.RUNNING.value
                    and refreshed.cancel_requested_at is not None
                ):
                    return refreshed
                raise ExecutionError("SESSION_STATE_CONFLICT", "Audit session state changed concurrently.")

        return (
            await db.execute(
                select(AuditSession).execution_options(populate_existing=True).where(
                    AuditSession.id == session_id,
                    AuditSession.user_id == user_id,
                )
            )
        ).scalar_one()

    async def finalize_cancelled(
        self,
        db: AsyncSession,
        *,
        user_id: str,
        session_id: str,
        expected_worker_id: str,
        now: datetime | None = None,
    ) -> AuditSession:
        """Worker-owned cancellation finalization requiring active lease and cancel_requested_at."""
        ts = _as_utc(now) if now is not None else _utc_now()
        res = await db.execute(
            update(AuditSession).execution_options(synchronize_session=False)
            .where(
                AuditSession.id == session_id,
                AuditSession.user_id == user_id,
                AuditSession.status == AuditSessionStatus.RUNNING.value,
                AuditSession.worker_id == expected_worker_id,
                AuditSession.lease_expires_at.is_not(None),
                AuditSession.lease_expires_at > ts,
                AuditSession.cancel_requested_at.is_not(None),
            )
            .values(
                status=AuditSessionStatus.CANCELLED.value,
                completed_at=ts,
                updated_at=ts,
            )
        )
        if res.rowcount != 1:
            await db.rollback()
            raise ExecutionError(
                "STALE_WORKER_CONFLICT",
                "Cannot finalize cancellation: worker lease expired, no cancel request, or session superseded.",
            )
        await db.commit()
        return (
            await db.execute(
                select(AuditSession).execution_options(populate_existing=True).where(
                    AuditSession.id == session_id,
                    AuditSession.user_id == user_id,
                )
            )
        ).scalar_one()

    async def finalize_expired_cancelled_session(
        self,
        db: AsyncSession,
        *,
        user_id: str,
        session_id: str,
        now: datetime | None = None,
    ) -> AuditSession:
        """Dedicated recovery path for expired running sessions with pending cancellation."""
        ts = _as_utc(now) if now is not None else _utc_now()
        res = await db.execute(
            update(AuditSession).execution_options(synchronize_session=False)
            .where(
                AuditSession.id == session_id,
                AuditSession.user_id == user_id,
                AuditSession.status == AuditSessionStatus.RUNNING.value,
                AuditSession.lease_expires_at.is_not(None),
                AuditSession.lease_expires_at <= ts,
                AuditSession.cancel_requested_at.is_not(None),
            )
            .values(
                status=AuditSessionStatus.CANCELLED.value,
                error_code="CANCELLED_AFTER_LEASE_EXPIRY",
                completed_at=ts,
                updated_at=ts,
            )
        )
        if res.rowcount != 1:
            await db.rollback()
            raise ExecutionError(
                "SESSION_NOT_CANCEL_RECOVERABLE",
                "Session is not an expired running session with a pending cancellation.",
            )
        await db.commit()
        return (
            await db.execute(
                select(AuditSession).execution_options(populate_existing=True).where(
                    AuditSession.id == session_id,
                    AuditSession.user_id == user_id,
                )
            )
        ).scalar_one()

    async def mark_session_timed_out(
        self,
        db: AsyncSession,
        *,
        user_id: str,
        session_id: str,
        expected_worker_id: str,
        now: datetime | None = None,
    ) -> AuditSession:
        """Worker-owned timeout finalization requiring active lease and no pending cancel."""
        ts = _as_utc(now) if now is not None else _utc_now()
        res = await db.execute(
            update(AuditSession).execution_options(synchronize_session=False)
            .where(
                AuditSession.id == session_id,
                AuditSession.user_id == user_id,
                AuditSession.status == AuditSessionStatus.RUNNING.value,
                AuditSession.worker_id == expected_worker_id,
                AuditSession.lease_expires_at.is_not(None),
                AuditSession.lease_expires_at > ts,
                AuditSession.cancel_requested_at.is_(None),
            )
            .values(
                status=AuditSessionStatus.TIMED_OUT.value,
                error_code="EXECUTION_TIMED_OUT",
                completed_at=ts,
                updated_at=ts,
            )
        )
        if res.rowcount != 1:
            await db.rollback()
            raise ExecutionError(
                "STALE_WORKER_CONFLICT",
                "Cannot mark session timed out: worker lease expired, cancelled, or session superseded.",
            )
        await db.commit()
        return (
            await db.execute(
                select(AuditSession).execution_options(populate_existing=True).where(
                    AuditSession.id == session_id,
                    AuditSession.user_id == user_id,
                )
            )
        ).scalar_one()

    @staticmethod
    def _validate_active_worker_lease(session: AuditSession, *, worker_id: str, now: datetime) -> None:
        """Fail closed if session is not running, owned by worker_id, and under an unexpired lease."""
        if (
            session.status != AuditSessionStatus.RUNNING.value
            or session.worker_id != worker_id
            or session.lease_expires_at is None
            or _as_utc(session.lease_expires_at) <= now
        ):
            raise ExecutionError(
                "STALE_WORKER_CONFLICT",
                "Cannot execute audit session: session is not running under a valid lease for this worker.",
            )

    async def _finalize_failure_or_cancel(
        self,
        db: AsyncSession,
        *,
        user_id: str,
        session_id: str,
        worker_id: str,
        error_code: str,
    ) -> AuditSession | None:
        """Mark session failed under worker fencing; finalize cancelled if a valid-lease cancel won."""
        try:
            await self._persistence.mark_session_failed(
                db,
                session_id=session_id,
                user_id=user_id,
                error_code=error_code,
                expected_worker_id=worker_id,
            )
            return None
        except PersistenceError as exc:
            if exc.code != "STALE_WORKER_CONFLICT":
                raise
            refreshed = (
                await db.execute(
                    select(AuditSession).execution_options(populate_existing=True).where(
                        AuditSession.id == session_id,
                        AuditSession.user_id == user_id,
                    )
                )
            ).scalar_one_or_none()
            now = _utc_now()
            if (
                refreshed is not None
                and refreshed.status == AuditSessionStatus.RUNNING.value
                and refreshed.worker_id == worker_id
                and refreshed.lease_expires_at is not None
                and _as_utc(refreshed.lease_expires_at) > now
                and refreshed.cancel_requested_at is not None
            ):
                return await self.finalize_cancelled(
                    db,
                    user_id=user_id,
                    session_id=session_id,
                    expected_worker_id=worker_id,
                )
            raise ExecutionError(
                "STALE_WORKER_CONFLICT",
                "Cannot mark audit session failed: worker lease expired, cancelled, or session superseded.",
            ) from None

    async def execute_claimed_session(
        self,
        db: AsyncSession,
        *,
        user_id: str,
        session_id: str,
        worker_id: str,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        cancel_event: threading.Event | None = None,
    ) -> AuditSession:
        """Execute an already-claimed running session outside any open DB transaction."""
        if timeout_seconds <= 0:
            raise ExecutionError("INVALID_TIMEOUT_SECONDS", "timeout_seconds must be positive.")

        session = (
            await db.execute(
                select(AuditSession).execution_options(populate_existing=True).where(
                    AuditSession.id == session_id,
                    AuditSession.user_id == user_id,
                )
            )
        ).scalar_one_or_none()
        if session is None:
            raise ExecutionError("SESSION_NOT_FOUND", "Audit session not found for authenticated owner.")

        # Pre-execution worker and lease fencing BEFORE loading project or accessing repository
        self._validate_active_worker_lease(session, worker_id=worker_id, now=_utc_now())
        if session.cancel_requested_at is not None:
            return await self.finalize_cancelled(
                db, user_id=user_id, session_id=session_id, expected_worker_id=worker_id
            )

        project = (
            await db.execute(
                select(EngineeringProject).where(
                    EngineeringProject.id == session.project_id,
                    EngineeringProject.user_id == user_id,
                )
            )
        ).scalar_one_or_none()
        if project is None:
            raise ExecutionError("PROJECT_NOT_FOUND", "Project not found for authenticated owner.")

        if session.analysis_mode != AnalysisMode.DETERMINISTIC_LOCAL.value:
            raise ExecutionError("UNSUPPORTED_ANALYSIS_MODE", "Only deterministic_local analysis mode is permitted.")
        if project.access_mode != AccessMode.LOCAL_FS.value:
            raise ExecutionError("UNSUPPORTED_ACCESS_MODE", "Only local_fs repository access mode is permitted.")

        selected_agents = list(session.selected_agents_json or [])
        budget = AuditBudgetConfig.model_validate(session.audit_config_json or {})
        root_path = project.root_path
        excluded_globs = list(project.excluded_globs_json or [])
        project_id = project.id

        # Re-check worker lease & cancellation immediately prior to launching worker thread
        prelaunch = (
            await db.execute(
                select(AuditSession).execution_options(populate_existing=True).where(
                    AuditSession.id == session_id,
                    AuditSession.user_id == user_id,
                )
            )
        ).scalar_one_or_none()
        if prelaunch is None:
            await db.rollback()
            raise ExecutionError("SESSION_NOT_FOUND", "Audit session not found for authenticated owner.")
        self._validate_active_worker_lease(prelaunch, worker_id=worker_id, now=_utc_now())
        if prelaunch.cancel_requested_at is not None:
            return await self.finalize_cancelled(
                db, user_id=user_id, session_id=session_id, expected_worker_id=worker_id
            )

        # End read transaction before offloading filesystem/agent work
        await db.rollback()

        token = cancel_event if cancel_event is not None else threading.Event()
        try:
            was_cancelled, snapshot_id, base_revision, results = await asyncio.wait_for(
                asyncio.to_thread(
                    _run_agents_in_worker_thread,
                    root_path=root_path,
                    excluded_globs=excluded_globs,
                    selected_agents=selected_agents,
                    budget=budget,
                    registry=self._registry,
                    cancel_event=token,
                ),
                timeout=timeout_seconds,
            )
        except asyncio.TimeoutError:
            token.set()
            try:
                return await self.mark_session_timed_out(
                    db, user_id=user_id, session_id=session_id, expected_worker_id=worker_id
                )
            except ExecutionError as exc:
                if exc.code == "STALE_WORKER_CONFLICT":
                    refreshed = (
                        await db.execute(
                            select(AuditSession).execution_options(populate_existing=True).where(
                                AuditSession.id == session_id,
                                AuditSession.user_id == user_id,
                            )
                        )
                    ).scalar_one_or_none()
                    now = _utc_now()
                    if (
                        refreshed is not None
                        and refreshed.status == AuditSessionStatus.RUNNING.value
                        and refreshed.worker_id == worker_id
                        and refreshed.lease_expires_at is not None
                        and _as_utc(refreshed.lease_expires_at) > now
                        and refreshed.cancel_requested_at is not None
                    ):
                        return await self.finalize_cancelled(
                            db, user_id=user_id, session_id=session_id, expected_worker_id=worker_id
                        )
                raise
        except asyncio.CancelledError:
            token.set()
            raise
        except (RepoAccessError, SnapshotConsistencyError) as exc:
            token.set()
            err_code = getattr(exc, "code", "REPO_ACCESS_ERROR")
            cancelled = await self._finalize_failure_or_cancel(
                db,
                user_id=user_id,
                session_id=session_id,
                worker_id=worker_id,
                error_code=err_code,
            )
            if cancelled is not None:
                return cancelled
            raise ExecutionError(err_code, "Repository snapshot or access failed during audit execution.") from None
        except Exception:
            token.set()
            cancelled = await self._finalize_failure_or_cancel(
                db,
                user_id=user_id,
                session_id=session_id,
                worker_id=worker_id,
                error_code="EXECUTION_FAILED",
            )
            if cancelled is not None:
                return cancelled
            raise ExecutionError("EXECUTION_FAILED", "Unexpected error during audit execution.") from None

        # Pre-persistence cancellation checkpoint
        fresh_session = (
            await db.execute(
                select(AuditSession).execution_options(populate_existing=True).where(
                    AuditSession.id == session_id,
                    AuditSession.user_id == user_id,
                )
            )
        ).scalar_one_or_none()
        if was_cancelled or (fresh_session is not None and fresh_session.cancel_requested_at is not None):
            return await self.finalize_cancelled(
                db, user_id=user_id, session_id=session_id, expected_worker_id=worker_id
            )

        if not snapshot_id:
            cancelled = await self._finalize_failure_or_cancel(
                db,
                user_id=user_id,
                session_id=session_id,
                worker_id=worker_id,
                error_code="MISSING_SNAPSHOT_ID",
            )
            if cancelled is not None:
                return cancelled
            raise ExecutionError("MISSING_SNAPSHOT_ID", "Audit execution did not produce a snapshot identity.")

        try:
            return await self._persistence.persist_run_results(
                db,
                session_id=session_id,
                project_id=project_id,
                user_id=user_id,
                snapshot_id=snapshot_id,
                results=results,
                base_revision=base_revision,
                expected_worker_id=worker_id,
            )
        except PersistenceError as exc:
            if exc.code == "STALE_WORKER_CONFLICT":
                raise ExecutionError("STALE_WORKER_CONFLICT", str(exc)) from None
            raise

    async def execute_session(
        self,
        db: AsyncSession,
        *,
        user_id: str,
        session_id: str,
        worker_id: str | None = None,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        cancel_event: threading.Event | None = None,
    ) -> AuditSession:
        """Atomically claim a queued session and execute it end-to-end."""
        _, wid = await self.claim_session(
            db,
            user_id=user_id,
            session_id=session_id,
            worker_id=worker_id,
            lease_seconds=lease_seconds,
        )
        return await self.execute_claimed_session(
            db,
            user_id=user_id,
            session_id=session_id,
            worker_id=wid,
            timeout_seconds=timeout_seconds,
            cancel_event=cancel_event,
        )
