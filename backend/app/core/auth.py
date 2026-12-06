import hmac
import time
from dataclasses import dataclass
from typing import Annotated

import jwt
from fastapi import Depends, Request
from jwt import PyJWKClient

from app.core.config import Settings, get_settings
from app.core.errors import AppError
from app.schemas.common import ErrorCode

ACCESS_COOKIE_NAME = "scam_shield_access"
CSRF_COOKIE_NAME = "scam_shield_csrf"
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass(frozen=True)
class AuthUser:
    id: str
    email: str | None
    email_verified: bool
    auth_time: int | None
    role: str = "user"  # Server-assigned only; never read from profile payload (§6.3)


_jwks_clients: dict[str, PyJWKClient] = {}


def _get_jwks_client(supabase_url: str) -> PyJWKClient:
    jwks_url = f"{supabase_url.rstrip('/')}/auth/v1/.well-known/jwks.json"
    client = _jwks_clients.get(jwks_url)
    if client is None:
        client = PyJWKClient(jwks_url, cache_keys=True)
        _jwks_clients[jwks_url] = client
    return client


def _extract_interactive_auth_time(claims: dict) -> int | None:
    """Prefer interactive sign-in timestamp (`auth_time` or `amr[].timestamp`) over refresh `iat`."""
    raw_auth_time = claims.get("auth_time")
    if isinstance(raw_auth_time, (int, float)):
        return int(raw_auth_time)
    amr = claims.get("amr")
    if isinstance(amr, list):
        timestamps = [
            int(item["timestamp"])
            for item in amr
            if isinstance(item, dict) and isinstance(item.get("timestamp"), (int, float))
        ]
        if timestamps:
            return max(timestamps)
    iat = claims.get("iat")
    return int(iat) if isinstance(iat, (int, float)) else None


def decode_supabase_jwt(token: str, settings: Settings) -> AuthUser:
    """Verify Supabase JWT signature, expiry, audience, and issuer via JWKS (§4.2, SEC-002)."""
    if not settings.supabase_url:
        raise AppError(
            status_code=401,
            code=ErrorCode.UNAUTHENTICATED,
            message="Authentication provider is not configured.",
        )
    expected_issuer = f"{settings.supabase_url.rstrip('/')}/auth/v1"
    try:
        jwks_client = _get_jwks_client(settings.supabase_url)
        signing_key = jwks_client.get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256", "ES256"],
            audience=settings.supabase_jwt_aud,
            issuer=expected_issuer,
            options={"require": ["exp", "sub", "iss"]},
        )
    except jwt.PyJWTError as exc:
        raise AppError(
            status_code=401,
            code=ErrorCode.UNAUTHENTICATED,
            message="Invalid or expired authentication session.",
        ) from exc

    user_id = claims.get("sub")
    if not user_id or not isinstance(user_id, str):
        raise AppError(
            status_code=401,
            code=ErrorCode.UNAUTHENTICATED,
            message="Invalid authentication token subject.",
        )

    user_meta = claims.get("user_metadata") or {}
    email_verified = bool(
        claims.get("email_verified")
        or user_meta.get("email_verified")
        or claims.get("email_confirmed_at")
    )
    return AuthUser(
        id=user_id,
        email=claims.get("email"),
        email_verified=email_verified,
        auth_time=_extract_interactive_auth_time(claims),
        role="user",
    )


def _extract_auth_token(request: Request, enforce_csrf: bool = True) -> str | None:
    auth_header = request.headers.get("Authorization")
    if auth_header:
        parts = auth_header.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise AppError(
                status_code=401,
                code=ErrorCode.UNAUTHENTICATED,
                message="Malformed Authorization header.",
            )
        return parts[1].strip()

    cookie_token = request.cookies.get(ACCESS_COOKIE_NAME)
    if cookie_token:
        if enforce_csrf and request.method.upper() in MUTATING_METHODS:
            csrf_cookie = request.cookies.get(CSRF_COOKIE_NAME) or ""
            csrf_header = request.headers.get("X-CSRF-Token") or ""
            if not csrf_cookie or not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header):
                raise AppError(
                    status_code=403,
                    code=ErrorCode.FORBIDDEN,
                    message="Missing or invalid CSRF token.",
                )
        return cookie_token
    return None


async def get_optional_user(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthUser | None:
    token = _extract_auth_token(request)
    if token is None:
        return None
    return decode_supabase_jwt(token, settings)


async def get_current_user(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthUser:
    token = _extract_auth_token(request)
    if token is None:
        raise AppError(
            status_code=401,
            code=ErrorCode.UNAUTHENTICATED,
            message="Authentication is required for this operation.",
        )
    return decode_supabase_jwt(token, settings)


async def require_verified_user(
    user: Annotated[AuthUser, Depends(get_current_user)],
) -> AuthUser:
    if not user.email_verified:
        raise AppError(
            status_code=403,
            code=ErrorCode.EMAIL_NOT_VERIFIED,
            message="Please verify your email address before saving or managing scan history.",
        )
    return user


async def require_recent_auth(
    user: Annotated[AuthUser, Depends(get_current_user)],
) -> AuthUser:
    """Enforce recent interactive authentication (<= 15 min) for sensitive account deletion (§6.4)."""
    if user.auth_time is None or (time.time() - user.auth_time) > 900:
        raise AppError(
            status_code=403,
            code=ErrorCode.FORBIDDEN,
            message="Please sign in again recently before deleting your account.",
        )
    return user
