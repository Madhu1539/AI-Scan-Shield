import secrets
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import auth as auth_core
from app.core.auth import (
    ACCESS_COOKIE_NAME,
    CSRF_COOKIE_NAME,
    AuthUser,
    get_current_user,
    require_recent_auth,
)
from app.core.config import Settings, get_settings
from app.core.errors import AppError
from app.db.models import AuditEvent, DeletionLedger, Profile, Scan
from app.db.session import get_db
from app.schemas.api import (
    DeleteConfirmRequest,
    DeletionOutcomeResponse,
    ProfilePatchRequest,
    ProfileResponse,
)
from app.schemas.common import ErrorCode
from app.services.privacy import auth_scan_cache
from app.services.scan_store import ensure_profile

router = APIRouter(prefix="/api", tags=["auth_profile"])


class SessionExchangeRequest(BaseModel):
    access_token: str = Field(..., min_length=10, max_length=8192)


@router.post("/auth/session", response_model=ProfileResponse)
async def create_bff_session(
    payload: SessionExchangeRequest,
    response: Response,
    db: Annotated[AsyncSession, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> ProfileResponse:
    """Exchange verified Supabase access token into an HttpOnly cookie + CSRF token (§6.1.1, SEC-005)."""
    user = auth_core.decode_supabase_jwt(payload.access_token, settings)
    profile = await ensure_profile(db, user, settings.default_retention_days)
    csrf_token = secrets.token_urlsafe(32)
    is_prod = settings.app_env.lower() == "production"

    response.set_cookie(
        key=ACCESS_COOKIE_NAME,
        value=payload.access_token,
        max_age=900,
        httponly=True,
        secure=is_prod,
        samesite="lax",
        path="/api",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=900,
        httponly=False,
        secure=is_prod,
        samesite="lax",
        path="/",
    )
    return ProfileResponse(
        id=profile.id,
        email=user.email,
        display_name=profile.display_name,
        language=profile.language,  # type: ignore[arg-type]
        retention_days=profile.retention_days,
        save_history_consent=profile.save_history_consent,
        email_verified=user.email_verified,
        created_at=profile.created_at,
    )


@router.post("/auth/logout")
async def logout_bff_session(request: Request, response: Response) -> dict[str, str]:
    """Clear HttpOnly session and CSRF cookies (§6.1.1)."""
    # Enforce double-submit CSRF check when cookie-authenticated without failing on expired JWTs
    auth_core._extract_auth_token(request)
    response.delete_cookie(key=ACCESS_COOKIE_NAME, path="/api")
    response.delete_cookie(key=CSRF_COOKIE_NAME, path="/")
    return {"status": "signed_out"}


@router.get("/auth/me", response_model=ProfileResponse)
async def get_me(
    user: Annotated[AuthUser, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> ProfileResponse:
    profile = await ensure_profile(db, user, settings.default_retention_days)
    return ProfileResponse(
        id=profile.id,
        email=user.email,
        display_name=profile.display_name,
        language=profile.language,  # type: ignore[arg-type]
        retention_days=profile.retention_days,
        save_history_consent=profile.save_history_consent,
        email_verified=user.email_verified,
        created_at=profile.created_at,
    )


@router.patch("/profile", response_model=ProfileResponse)
async def update_profile(
    payload: ProfilePatchRequest,
    user: Annotated[AuthUser, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> ProfileResponse:
    """Update allowlisted profile fields only; client cannot set role (§6.3)."""
    profile = await ensure_profile(db, user, settings.default_retention_days)
    if payload.display_name is not None:
        profile.display_name = payload.display_name.strip() or None
    if payload.language is not None:
        profile.language = payload.language
    if payload.retention_days is not None:
        profile.retention_days = payload.retention_days
    if payload.save_history_consent is not None:
        profile.save_history_consent = payload.save_history_consent

    db.add(
        AuditEvent(
            actor_id=user.id,
            action="profile_updated",
            resource_type="profile",
            resource_id=user.id,
            outcome="success",
        )
    )
    await db.commit()
    await db.refresh(profile)

    return ProfileResponse(
        id=profile.id,
        email=user.email,
        display_name=profile.display_name,
        language=profile.language,  # type: ignore[arg-type]
        retention_days=profile.retention_days,
        save_history_consent=profile.save_history_consent,
        email_verified=user.email_verified,
        created_at=profile.created_at,
    )


@router.delete("/account", response_model=DeletionOutcomeResponse)
async def delete_account(
    payload: DeleteConfirmRequest,
    response: Response,
    user: Annotated[AuthUser, Depends(require_recent_auth)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> DeletionOutcomeResponse:
    """Delete live user profile & scans, purge cache, anonymize audit logs (§11)."""
    if not payload.confirm:
        raise AppError(
            status_code=422,
            code=ErrorCode.VALIDATION_ERROR,
            message="Explicit confirmation is required to delete your account.",
        )

    auth_scan_cache.purge_user(user.id)

    scan_ids_res = await db.execute(select(Scan.id).where(Scan.user_id == user.id))
    scan_ids = [r[0] for r in scan_ids_res.all()]
    for sid in scan_ids:
        db.add(DeletionLedger(entity_type="scan", entity_id=sid))
    db.add(DeletionLedger(entity_type="user", entity_id=user.id))

    prof_res = await db.execute(select(Profile).where(Profile.id == user.id))
    profile = prof_res.scalar_one_or_none()
    if profile is not None:
        await db.delete(profile)

    # Anonymize actor_id in audit_events (§11)
    await db.execute(
        update(AuditEvent)
        .where(AuditEvent.actor_id == user.id)
        .values(actor_id="anonymized_deleted_user")
    )
    db.add(
        AuditEvent(
            actor_id="anonymized_deleted_user",
            action="account_deleted",
            resource_type="profile",
            resource_id="redacted",
            outcome="success",
        )
    )
    await db.commit()

    response.delete_cookie(key=ACCESS_COOKIE_NAME, path="/api")
    response.delete_cookie(key=CSRF_COOKIE_NAME, path="/")

    return DeletionOutcomeResponse(
        status="deleted",
        deleted_count=len(scan_ids),
        details={
            "live_profile_and_scans": "deleted",
            "cache": "purged",
            "audit_events": "anonymized",
            "backups": "pending_rotation_with_deletion_ledger",
        },
    )
