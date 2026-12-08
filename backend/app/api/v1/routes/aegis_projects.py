from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.aegis.repo_access import RepoAccessError, validate_project_root_path
from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.db.models.aegis import EngineeringProject
from app.db.session import get_db
from app.schemas.aegis import (
    AccessMode,
    AnalysisMode,
    EngineeringProjectCreate,
    EngineeringProjectResponse,
    EngineeringProjectUpdate,
)

router = APIRouter(prefix="/aegis/projects", tags=["aegis"])


def _to_response(p: EngineeringProject) -> EngineeringProjectResponse:
    return EngineeringProjectResponse(
        project_id=UUID(p.id),
        name=p.name,
        root_path=p.root_path,
        access_mode=AccessMode(p.access_mode),
        default_analysis_mode=AnalysisMode(p.default_analysis_mode),
        cloud_ai_enabled=bool(p.cloud_ai_enabled),
        excluded_globs=list(p.excluded_globs_json or []),
        created_at=p.created_at,
        updated_at=p.updated_at,
    )


async def _require_owned_project(
    db: AsyncSession,
    project_id: UUID,
    principal: AuthenticatedPrincipal,
) -> EngineeringProject:
    res = await db.execute(
        select(EngineeringProject).where(
            EngineeringProject.id == str(project_id),
            EngineeringProject.user_id == principal.user_id,
        )
    )
    proj = res.scalar_one_or_none()
    if proj is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "PROJECT_NOT_FOUND", "message": "Engineering project not found."},
        )
    return proj


@router.post("", response_model=EngineeringProjectResponse, status_code=status.HTTP_201_CREATED)
async def register_project(
    payload: EngineeringProjectCreate,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    if payload.access_mode == AccessMode.LOCAL_FS:
        try:
            resolved_root = validate_project_root_path(payload.root_path)
            canonical_path = str(resolved_root)
        except RepoAccessError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": exc.code, "message": str(exc)},
            ) from exc
    else:
        canonical_path = payload.root_path.strip()

    if payload.default_analysis_mode == AnalysisMode.OPT_IN_CLOUD_AI and not payload.cloud_ai_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "code": "CLOUD_AI_NOT_ENABLED",
                "message": "cloud_ai_enabled must be true to set default_analysis_mode to opt_in_cloud_ai.",
            },
        )

    project = EngineeringProject(
        user_id=principal.user_id,
        name=payload.name.strip(),
        root_path=canonical_path,
        access_mode=payload.access_mode.value,
        default_analysis_mode=payload.default_analysis_mode.value,
        cloud_ai_enabled=payload.cloud_ai_enabled,
        excluded_globs_json=list(payload.excluded_globs),
    )
    db.add(project)
    await db.commit()
    await db.refresh(project)
    return _to_response(project)


@router.get("", response_model=list[EngineeringProjectResponse])
async def list_projects(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    res = await db.execute(
        select(EngineeringProject)
        .where(EngineeringProject.user_id == principal.user_id)
        .order_by(EngineeringProject.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    return [_to_response(p) for p in res.scalars().all()]


@router.get("/{project_id}", response_model=EngineeringProjectResponse)
async def get_project(
    project_id: UUID,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    project = await _require_owned_project(db, project_id, principal)
    return _to_response(project)


@router.patch("/{project_id}", response_model=EngineeringProjectResponse)
async def update_project(
    project_id: UUID,
    payload: EngineeringProjectUpdate,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    project = await _require_owned_project(db, project_id, principal)
    if payload.name is not None:
        project.name = payload.name.strip()
    if payload.cloud_ai_enabled is not None:
        project.cloud_ai_enabled = payload.cloud_ai_enabled
        if not payload.cloud_ai_enabled and project.default_analysis_mode == AnalysisMode.OPT_IN_CLOUD_AI.value:
            project.default_analysis_mode = AnalysisMode.DETERMINISTIC_LOCAL.value
    if payload.default_analysis_mode is not None:
        if payload.default_analysis_mode == AnalysisMode.OPT_IN_CLOUD_AI and not project.cloud_ai_enabled:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "code": "CLOUD_AI_NOT_ENABLED",
                    "message": "Enable cloud_ai_enabled before selecting opt_in_cloud_ai.",
                },
            )
        project.default_analysis_mode = payload.default_analysis_mode.value
    if payload.excluded_globs is not None:
        project.excluded_globs_json = list(payload.excluded_globs)

    await db.commit()
    await db.refresh(project)
    return _to_response(project)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_project(
    project_id: UUID,
    db: AsyncSession = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    project = await _require_owned_project(db, project_id, principal)
    await db.delete(project)
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
