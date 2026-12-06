from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthUser, get_current_user
from app.db.models import Scan
from app.db.session import get_db
from app.schemas.api import CategoryTrendItem, DashboardSummaryResponse, ScanSummaryItem
from app.schemas.common import OverallStatus, RiskLevel, ScamCategory, ScanType

router = APIRouter(prefix="/api", tags=["dashboard"])


@router.get("/dashboard/summary", response_model=DashboardSummaryResponse)
async def get_dashboard_summary(
    user: Annotated[AuthUser, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> DashboardSummaryResponse:
    """Return real metrics from the authenticated user's own persisted scans (§5.4, §8.2)."""
    risk_rows = (
        await db.execute(
            select(Scan.risk_level, func.count())
            .where(Scan.user_id == user.id)
            .group_by(Scan.risk_level)
        )
    ).all()
    risk_counts = {str(level): int(cnt) for level, cnt in risk_rows}
    total_scans = sum(risk_counts.values())
    high_critical_count = risk_counts.get(RiskLevel.HIGH.value, 0) + risk_counts.get(
        RiskLevel.CRITICAL.value, 0
    )
    low_risk_count = risk_counts.get(RiskLevel.LOW.value, 0)
    unable_to_assess_count = risk_counts.get(RiskLevel.UNABLE_TO_ASSESS.value, 0)

    recent_rows = (
        await db.execute(
            select(Scan)
            .where(Scan.user_id == user.id)
            .order_by(Scan.created_at.desc())
            .limit(5)
        )
    ).scalars().all()
    recent_scans = [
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
        for r in recent_rows
    ]

    cat_rows = (
        await db.execute(
            select(Scan.category, func.count())
            .where(Scan.user_id == user.id)
            .group_by(Scan.category)
        )
    ).all()
    category_breakdown = [
        CategoryTrendItem(category=ScamCategory(cat), count=int(cnt))
        for cat, cnt in cat_rows
    ]

    return DashboardSummaryResponse(
        total_scans=total_scans,
        high_critical_count=high_critical_count,
        low_risk_count=low_risk_count,
        unable_to_assess_count=unable_to_assess_count,
        recent_scans=recent_scans,
        category_breakdown=category_breakdown,
        is_demo_data=False,
    )
