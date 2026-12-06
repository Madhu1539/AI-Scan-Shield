import asyncio
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthUser, get_optional_user
from app.core.config import Settings, get_settings
from app.core.errors import AppError, get_request_id
from app.db.session import get_db
from app.schemas.analysis import (
    AnalysisResult,
    ErrorDetail,
    ErrorEnvelope,
    TextAnalyzeRequest,
    UrlAnalyzeRequest,
)
from app.schemas.api import HealthResponse
from app.schemas.common import CheckStatus, ErrorCode, OverallStatus
from app.services.ai_analyzer import run_ai_assessment
from app.services.privacy import auth_scan_cache, compute_content_hmac
from app.services.rate_limit import rate_limiter
from app.services.rules import normalize_text, run_text_rules
from app.services.scan_store import persist_scan_for_user
from app.services.scorer import (
    UrlLexicalOutcome,
    compute_text_decision,
    compute_url_decision,
)
from app.services.url_parser import analyze_url_lexical, validate_and_parse_url
from app.services.url_reputation import check_domain_age, check_url_reputation

router = APIRouter(prefix="/api", tags=["analysis"])


def _client_ip(request: Request, settings: Settings) -> str:
    direct_ip = request.client.host if request.client else "unknown"
    trusted = settings.trusted_proxies_set
    if trusted and direct_ip in trusted:
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            hops = [h.strip() for h in forwarded.split(",") if h.strip()]
            for hop in reversed(hops):
                if hop not in trusted:
                    return hop
            if hops:
                return hops[0]
    return direct_ip


@router.get("/health", response_model=HealthResponse, tags=["system"])
async def health_check() -> HealthResponse:
    return HealthResponse(status="ok", version="0.1.0")


@router.post(
    "/analyze/text",
    response_model=AnalysisResult,
    responses={
        413: {"model": ErrorEnvelope, "description": "Content Too Large"},
        422: {"model": ErrorEnvelope, "description": "Unprocessable Content"},
        429: {"model": ErrorEnvelope},
        503: {"model": ErrorEnvelope},
    },
)
async def analyze_text(
    request: Request,
    payload: TextAnalyzeRequest,
    settings: Annotated[Settings, Depends(get_settings)],
    user: Annotated[AuthUser | None, Depends(get_optional_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> AnalysisResult:
    """Analyze suspicious text or email content (§7.2, §7.5.3)."""
    if user is not None:
        rate_limiter.check_and_record(f"user:{user.id}", settings.auth_rate_limit_per_hour)
    else:
        rate_limiter.check_and_record(
            f"ip:{_client_ip(request, settings)}", settings.guest_rate_limit_per_hour
        )

    cleaned_raw = payload.content.replace("\x00", "")
    trimmed = cleaned_raw.strip()
    if len(trimmed) < settings.min_text_length:
        raise AppError(
            status_code=422,
            code=ErrorCode.VALIDATION_ERROR,
            message=f"Please enter at least {settings.min_text_length} characters.",
            details=[ErrorDetail(field="content", issue="too_short")],
        )
    if len(trimmed) > settings.max_text_length:
        raise AppError(
            status_code=413,
            code=ErrorCode.PAYLOAD_TOO_LARGE,
            message=f"Input exceeds the {settings.max_text_length}-character limit. Please shorten or split it.",
            details=[ErrorDetail(field="content", issue="too_long")],
        )

    normalized = normalize_text(trimmed)

    # Authenticated-only cache lookup (§13.1; guests never use cache or persistence)
    cache_key: str | None = None
    if user is not None:
        cache_key = compute_content_hmac(
            settings.content_hmac_secret,
            user.id,
            payload.scan_type,
            f"{payload.language}\0{payload.context or ''}\0{normalized}",
        )
        cached = auth_scan_cache.get(cache_key)
        if cached is not None:
            cached.request_id = get_request_id(request)
            return cached

    rules_ok = True
    rule_out = None
    try:
        rule_out = run_text_rules(normalized, payload.language)
    except Exception:
        rules_ok = False

    ai_outcome = await run_ai_assessment(
        normalized_text=normalized,
        scan_type=payload.scan_type,
        context=payload.context,
        language=rule_out.language if rule_out else payload.language,
        floors_triggered=rule_out.floors_triggered if rule_out else [],
        settings=settings,
    )

    result = compute_text_decision(
        request_id=get_request_id(request),
        scan_type=payload.scan_type,
        rules_ok=rules_ok,
        rule_out=rule_out,
        ai_outcome=ai_outcome,
        prompt_version=settings.prompt_version,
        rules_version=settings.rules_version,
        scoring_version=settings.scoring_version,
    )

    if user is not None:
        result = await persist_scan_for_user(db, user, result, normalized, settings)
        # Never cache degraded/incomplete results so recovery works immediately
        if cache_key is not None and result.status == OverallStatus.COMPLETED:
            auth_scan_cache.set(cache_key, result, settings.cache_ttl_seconds)

    return result


@router.post(
    "/analyze/url",
    response_model=AnalysisResult,
    responses={
        422: {"model": ErrorEnvelope, "description": "Unprocessable Content"},
        429: {"model": ErrorEnvelope},
        503: {"model": ErrorEnvelope},
    },
)
async def analyze_url(
    request: Request,
    payload: UrlAnalyzeRequest,
    settings: Annotated[Settings, Depends(get_settings)],
    user: Annotated[AuthUser | None, Depends(get_optional_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> AnalysisResult:
    """Assess URL risk safely without fetching the target website (§7.3, §7.5.5)."""
    if user is not None:
        rate_limiter.check_and_record(f"user:{user.id}", settings.auth_rate_limit_per_hour)
    else:
        rate_limiter.check_and_record(
            f"ip:{_client_ip(request, settings)}", settings.guest_rate_limit_per_hour
        )

    parsed_url = validate_and_parse_url(payload.url)

    cache_key: str | None = None
    if user is not None:
        cache_key = compute_content_hmac(
            settings.content_hmac_secret,
            user.id,
            "url",
            f"{payload.context or ''}\0{parsed_url.normalized_url}",
        )
        cached = auth_scan_cache.get(cache_key)
        if cached is not None:
            cached.request_id = get_request_id(request)
            return cached

    lex_ok = True
    lexical_signals = []
    try:
        lexical_signals = analyze_url_lexical(parsed_url)
    except Exception:
        lex_ok = False

    lexical_outcome = UrlLexicalOutcome(
        status=CheckStatus.COMPLETED if lex_ok else CheckStatus.FAILED,
        signals=lexical_signals,
        error_code=None if lex_ok else "internal_error",
    )

    rep_outcome, age_outcome = await asyncio.gather(
        check_url_reputation(parsed_url, settings),
        check_domain_age(parsed_url, settings),
    )

    result = compute_url_decision(
        request_id=get_request_id(request),
        parsed_url=parsed_url,
        lexical_outcome=lexical_outcome,
        reputation_outcome=rep_outcome,
        domain_age_outcome=age_outcome,
        rules_version=settings.rules_version,
        prompt_version=settings.prompt_version,
        scoring_version=settings.scoring_version,
    )

    if user is not None:
        result = await persist_scan_for_user(
            db, user, result, parsed_url.normalized_url, settings
        )
        if cache_key is not None and result.status == OverallStatus.COMPLETED:
            auth_scan_cache.set(cache_key, result, settings.cache_ttl_seconds)

    return result
