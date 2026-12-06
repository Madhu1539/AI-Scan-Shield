import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.auth import AuthUser, get_current_user
from app.core.errors import AppError
from app.db.models import AuditEvent, DeletionLedger, Scan, ScanFeedback
from app.db.session import get_db
from app.schemas.analysis import (
    AnalysisResult,
    CheckResult,
    Indicator,
    ModelMetadata,
    Recommendation,
    ScoreBreakdown,
)
from app.schemas.api import (
    DeleteConfirmRequest,
    DeletionOutcomeResponse,
    FeedbackRequest,
    FeedbackResponse,
    ScanDetailResponse,
    ScanListResponse,
    ScanSummaryItem,
)
from app.schemas.common import (
    CorrelationGroup,
    ErrorCode,
    OverallStatus,
    RiskLevel,
    ScamCategory,
    ScanType,
)
from app.services.privacy import auth_scan_cache, redact_sensitive_data

router = APIRouter(prefix="/api", tags=["scans"])


def _row_to_analysis_result(row: Scan) -> AnalysisResult:
    indicators = [
        Indicator(
            type=i.type,
            group=CorrelationGroup(i.group_name),
            counted=i.counted,
            severity=i.severity,  # type: ignore[arg-type]
            evidence_snippet=i.evidence_snippet,
            explanation=i.explanation,
            source=i.source,  # type: ignore[arg-type]
        )
        for i in row.indicators
    ]
    recommendations = [
        Recommendation(
            priority=r.priority,
            action=r.action_text,
            reason=r.reason,
            incident_stage=r.incident_stage,  # type: ignore[arg-type]
        )
        for r in sorted(row.recommendations, key=lambda x: x.priority)
    ]
    return AnalysisResult(
        scan_id=row.id,
        request_id=row.request_id,
        scan_type=ScanType(row.input_type),
        status=OverallStatus(row.status),
        reason=row.reason,  # type: ignore[arg-type]
        risk_score=row.risk_score,
        risk_level=RiskLevel(row.risk_level),
        primary_category=ScamCategory(row.category),
        language=row.language,
        summary=row.summary,
        verdict_note=row.verdict_note,
        score_breakdown=ScoreBreakdown.model_validate(row.score_breakdown),
        indicators=indicators,
        recommendations=recommendations,
        checks=[CheckResult.model_validate(c) for c in row.checks],
        limitations=list(row.limitations or []),
        extracted_urls=list(row.extracted_urls or []),
        model_metadata=ModelMetadata.model_validate(row.model_metadata),
    )


@router.get("/scans", response_model=ScanListResponse)
async def list_scans(
    user: Annotated[AuthUser, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
    q: str | None = Query(default=None, max_length=100),
    risk_level: RiskLevel | None = None,
    input_type: ScanType | None = None,
    category: ScamCategory | None = None,
    sort: Literal["created_at_desc", "created_at_asc", "risk_score_desc"] = "created_at_desc",
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=50),
) -> ScanListResponse:
    """List current user's scans only (server-side filtering, pagination, sort allowlist)."""
    filters = [Scan.user_id == user.id]
    if risk_level is not None:
        filters.append(Scan.risk_level == risk_level.value)
    if input_type is not None:
        filters.append(Scan.input_type == input_type.value)
    if category is not None:
        filters.append(Scan.category == category.value)
    if q and q.strip():
        escaped_q = q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        term = f"%{escaped_q}%"
        filters.append(
            or_(
                Scan.safe_preview.ilike(term, escape="\\"),
                Scan.category.ilike(term, escape="\\"),
            )
        )

    count_stmt = select(func.count()).select_from(Scan).where(*filters)
    total = int((await db.execute(count_stmt)).scalar_one())

    order_map = {
        "created_at_desc": Scan.created_at.desc(),
        "created_at_asc": Scan.created_at.asc(),
        "risk_score_desc": Scan.risk_score.desc(),
    }
    stmt = (
        select(Scan)
        .where(*filters)
        .order_by(order_map[sort])
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    rows = (await db.execute(stmt)).scalars().all()
    items = [
        ScanSummaryItem(
            scan_id=r.id,
            scan_type=ScanType(r.input_type),
            safe_preview=r.safe_preview,
            risk_score=r.risk_score,
            risk_level=RiskLevel(r.risk_level),
            primary_category=ScamCategory(r.category),
            status=OverallStatus(r.status),
            created_at=r.created_at,
        )
        for r in rows
    ]
    return ScanListResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/scans/{scan_id}", response_model=ScanDetailResponse)
async def get_scan_detail(
    scan_id: str,
    user: Annotated[AuthUser, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> ScanDetailResponse:
    """Return scan detail after strict ownership check; returns 404 for other users' scans (§6.3)."""
    stmt = (
        select(Scan)
        .options(selectinload(Scan.indicators), selectinload(Scan.recommendations))
        .where(Scan.id == scan_id, Scan.user_id == user.id)
    )
    row = (await db.execute(stmt)).scalar_one_or_none()
    if row is None:
        raise AppError(
            status_code=404,
            code=ErrorCode.NOT_FOUND,
            message="Scan not found.",
        )
    return ScanDetailResponse(
        scan_id=row.id,
        safe_preview=row.safe_preview,
        created_at=row.created_at,
        result=_row_to_analysis_result(row),
    )


@router.delete("/scans/{scan_id}", response_model=DeletionOutcomeResponse)
async def delete_scan(
    scan_id: str,
    user: Annotated[AuthUser, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> DeletionOutcomeResponse:
    stmt = select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id)
    row = (await db.execute(stmt)).scalar_one_or_none()
    if row is None:
        raise AppError(status_code=404, code=ErrorCode.NOT_FOUND, message="Scan not found.")

    auth_scan_cache.purge_user(user.id)
    db.add(DeletionLedger(entity_type="scan", entity_id=row.id))
    await db.delete(row)
    db.add(
        AuditEvent(
            actor_id=user.id,
            action="scan_deleted",
            resource_type="scan",
            resource_id=scan_id,
            outcome="success",
        )
    )
    await db.commit()
    return DeletionOutcomeResponse(status="deleted", deleted_count=1, details={"scan": "deleted"})


@router.delete("/scans", response_model=DeletionOutcomeResponse)
async def clear_scan_history(
    payload: DeleteConfirmRequest,
    user: Annotated[AuthUser, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> DeletionOutcomeResponse:
    if not payload.confirm:
        raise AppError(
            status_code=422,
            code=ErrorCode.VALIDATION_ERROR,
            message="Confirmation is required to clear your scan history.",
        )
    auth_scan_cache.purge_user(user.id)
    id_res = await db.execute(select(Scan.id).where(Scan.user_id == user.id))
    ids = [r[0] for r in id_res.all()]
    for sid in ids:
        db.add(DeletionLedger(entity_type="scan", entity_id=sid))
    await db.execute(delete(Scan).where(Scan.user_id == user.id))
    db.add(
        AuditEvent(
            actor_id=user.id,
            action="history_cleared",
            resource_type="scan_history",
            resource_id=user.id,
            outcome="success",
        )
    )
    await db.commit()
    return DeletionOutcomeResponse(
        status="deleted",
        deleted_count=len(ids),
        details={"history": "cleared", "cache": "purged"},
    )


@router.post("/scans/{scan_id}/feedback", response_model=FeedbackResponse)
async def submit_feedback(
    scan_id: str,
    payload: FeedbackRequest,
    user: Annotated[AuthUser, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> FeedbackResponse:
    if not payload.consent:
        raise AppError(
            status_code=422,
            code=ErrorCode.VALIDATION_ERROR,
            message="Consent is required before storing feedback.",
        )
    scan_res = await db.execute(
        select(Scan.id).where(Scan.id == scan_id, Scan.user_id == user.id)
    )
    if scan_res.scalar_one_or_none() is None:
        raise AppError(status_code=404, code=ErrorCode.NOT_FOUND, message="Scan not found.")

    fb_id = str(uuid.uuid4())
    comment_redacted = (
        redact_sensitive_data(payload.comment, max_length=400) if payload.comment else None
    )
    db.add(
        ScanFeedback(
            id=fb_id,
            scan_id=scan_id,
            user_id=user.id,
            rating=payload.rating,
            comment_redacted=comment_redacted,
            consent=payload.consent,
        )
    )
    await db.commit()
    return FeedbackResponse(id=fb_id, scan_id=scan_id)
