import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthUser
from app.core.config import Settings
from app.db.models import (
    AuditEvent,
    DeletionLedger,
    Profile,
    Scan,
    ScanIndicator,
    ScanRecommendation,
)
from app.schemas.analysis import AnalysisResult
from app.services.privacy import (
    compute_content_hmac,
    redact_sensitive_data,
    strip_url_query_for_storage,
)


async def ensure_profile(
    db: AsyncSession, user: AuthUser, default_retention_days: int = 90
) -> Profile:
    res = await db.execute(select(Profile).where(Profile.id == user.id))
    profile = res.scalar_one_or_none()
    if profile is None:
        profile = Profile(
            id=user.id,
            display_name=None,
            language="en",
            retention_days=default_retention_days,
            save_history_consent=True,
        )
        db.add(profile)
        try:
            await db.commit()
            await db.refresh(profile)
        except IntegrityError:
            await db.rollback()
            res = await db.execute(select(Profile).where(Profile.id == user.id))
            existing = res.scalar_one()
            return existing
    return profile


async def persist_scan_for_user(
    db: AsyncSession,
    user: AuthUser,
    result: AnalysisResult,
    normalized_input: str,
    settings: Settings,
) -> AnalysisResult:
    """Persist scan metadata for verified, consenting authenticated users only (§11, §13.1)."""
    if not user.email_verified:
        if "History not saved: verify your email address to save scan history." not in result.limitations:
            result.limitations.append(
                "History not saved: verify your email address to save scan history."
            )
        return result

    profile = await ensure_profile(db, user, settings.default_retention_days)
    if not profile.save_history_consent:
        if "History not saved: history retention is disabled in your privacy settings." not in result.limitations:
            result.limitations.append(
                "History not saved: history retention is disabled in your privacy settings."
            )
        return result

    now = datetime.now(UTC)
    scan_id = str(uuid.uuid4())
    safe_preview = redact_sensitive_data(normalized_input, max_length=180)
    hmac_val = compute_content_hmac(
        settings.content_hmac_secret,
        user.id,
        result.scan_type.value,
        normalized_input,
    )
    expires_at = now + timedelta(days=profile.retention_days)

    scan_row = Scan(
        id=scan_id,
        user_id=user.id,
        request_id=result.request_id,
        input_type=result.scan_type.value,
        safe_preview=safe_preview,
        content_hmac=hmac_val,
        risk_score=result.risk_score,
        score_breakdown=result.score_breakdown.model_dump(mode="json"),
        risk_level=result.risk_level.value,
        category=result.primary_category.value,
        language=result.language,
        summary=result.summary,
        verdict_note=result.verdict_note,
        status=result.status.value,
        reason=result.reason,
        checks=[c.model_dump(mode="json") for c in result.checks],
        limitations=result.limitations,
        extracted_urls=[strip_url_query_for_storage(u) for u in result.extracted_urls],
        model_metadata=result.model_metadata.model_dump(mode="json"),
        expires_at=expires_at,
        created_at=now,
    )
    db.add(scan_row)

    for ind in result.indicators:
        db.add(
            ScanIndicator(
                scan_id=scan_id,
                type=ind.type,
                group_name=ind.group.value,
                counted=ind.counted,
                severity=ind.severity,
                evidence_snippet=redact_sensitive_data(ind.evidence_snippet, max_length=200),
                explanation=ind.explanation,
                source=ind.source,
            )
        )

    for rec in result.recommendations:
        db.add(
            ScanRecommendation(
                scan_id=scan_id,
                priority=rec.priority,
                action_text=rec.action,
                reason=rec.reason,
                incident_stage=rec.incident_stage,
            )
        )

    db.add(
        AuditEvent(
            actor_id=user.id,
            action="scan_persisted",
            resource_type="scan",
            resource_id=scan_id,
            outcome="success",
        )
    )
    await db.commit()
    result.scan_id = scan_id
    return result


async def cleanup_expired_scans(db: AsyncSession) -> int:
    """Daily retention cleanup job removing expired scan rows (§11)."""
    now = datetime.now(UTC)
    expired_res = await db.execute(
        select(Scan.id).where(Scan.expires_at.is_not(None), Scan.expires_at <= now)
    )
    expired_ids = [row[0] for row in expired_res.all()]
    if not expired_ids:
        return 0

    for sid in expired_ids:
        db.add(DeletionLedger(entity_type="scan", entity_id=sid))
    await db.execute(delete(Scan).where(Scan.id.in_(expired_ids)))
    await db.commit()
    return len(expired_ids)
