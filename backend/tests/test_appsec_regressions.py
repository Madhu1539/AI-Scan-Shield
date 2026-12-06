"""AppSec regression tests verifying fixes for SEC-002 through SEC-009."""

import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.core import auth as auth_mod
from app.core.auth import (
    ACCESS_COOKIE_NAME,
    CSRF_COOKIE_NAME,
    AuthUser,
    decode_supabase_jwt,
)
from app.core.config import Settings, get_settings
from app.core.errors import AppError
from app.main import app
from app.schemas.common import CheckStatus
from app.services.privacy import auth_scan_cache
from app.services.rate_limit import rate_limiter
from app.services.url_parser import validate_and_parse_url
from app.services.url_reputation import check_domain_age


@pytest.fixture(autouse=True)
def _reset_state() -> None:
    rate_limiter.reset()
    auth_scan_cache.clear()


def _make_rsa_jwks(monkeypatch: pytest.MonkeyPatch):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    class FakeSigningKey:
        key = public_key

    class FakeJWKClient:
        def get_signing_key_from_jwt(self, _token: str) -> FakeSigningKey:
            return FakeSigningKey()

    monkeypatch.setattr(auth_mod, "_get_jwks_client", lambda _url: FakeJWKClient())
    return private_key


def test_sec002_jwt_rejects_wrong_or_missing_issuer_and_uses_amr_auth_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    private_key = _make_rsa_jwks(monkeypatch)
    settings = get_settings().model_copy(update={"supabase_url": "https://legit-project.supabase.co"})
    now = int(time.time())

    wrong_iss_token = jwt.encode(
        {
            "sub": "user-123",
            "aud": "authenticated",
            "iss": "https://attacker.example/auth/v1",
            "exp": now + 3600,
        },
        private_key,
        algorithm="RS256",
    )
    with pytest.raises(AppError) as exc_wrong:
        decode_supabase_jwt(wrong_iss_token, settings)
    assert exc_wrong.value.status_code == 401

    missing_iss_token = jwt.encode(
        {
            "sub": "user-123",
            "aud": "authenticated",
            "exp": now + 3600,
        },
        private_key,
        algorithm="RS256",
    )
    with pytest.raises(AppError) as exc_missing:
        decode_supabase_jwt(missing_iss_token, settings)
    assert exc_missing.value.status_code == 401

    # Fresh iat from token refresh, but stale original login timestamp in amr (> 900s ago)
    stale_amr_token = jwt.encode(
        {
            "sub": "user-123",
            "aud": "authenticated",
            "iss": "https://legit-project.supabase.co/auth/v1",
            "iat": now,
            "amr": [{"method": "password", "timestamp": now - 1000}],
            "exp": now + 3600,
        },
        private_key,
        algorithm="RS256",
    )
    user = decode_supabase_jwt(stale_amr_token, settings)
    assert user.auth_time == now - 1000

    # Account deletion requires recent auth (<= 900s) and rejects stale amr
    monkeypatch.setattr(auth_mod, "decode_supabase_jwt", lambda _t, _s: user)
    with TestClient(app) as client:
        r = client.request(
            "DELETE",
            "/api/account",
            headers={"Authorization": "Bearer stale-tok"},
            json={"confirm": True},
        )
        assert r.status_code == 403
        assert r.json()["error"]["code"] == "forbidden"


def test_sec003_and_sec007_config_rejects_wildcard_cors_and_weak_prod_hmac(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, cors_allow_origins="*")

    monkeypatch.delenv("CONTENT_HMAC_SECRET", raising=False)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, app_env="production")

    with pytest.raises(ValidationError):
        Settings(_env_file=None, app_env="production", content_hmac_secret="short")

    valid_prod = Settings(
        _env_file=None,
        app_env="production",
        content_hmac_secret="prod-hmac-secret-at-least-thirty-two-chars-long",
        cors_allow_origins="https://scamshield.example",
    )
    assert valid_prod.cors_origins_list == ["https://scamshield.example"]


def test_sec004_middleware_rejects_oversized_body_before_pydantic() -> None:
    huge_body = '{"content":"' + ("A" * 100_000) + '"}'
    with TestClient(app) as client:
        r = client.post(
            "/api/analyze/text",
            content=huge_body,
            headers={"Content-Type": "application/json"},
        )
        assert r.status_code == 413
        assert r.json()["error"]["code"] == "payload_too_large"


def test_sec005_httponly_cookie_session_and_csrf_protection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    u = AuthUser(
        id="cookie-bff-user",
        email="cookie@example.com",
        email_verified=True,
        auth_time=int(time.time()),
    )
    monkeypatch.setattr(auth_mod, "decode_supabase_jwt", lambda _t, _s: u)

    with TestClient(app) as client:
        s_resp = client.post(
            "/api/auth/session",
            json={"access_token": "valid-supabase-access-token"},
        )
        assert s_resp.status_code == 200
        assert ACCESS_COOKIE_NAME in client.cookies
        assert CSRF_COOKIE_NAME in client.cookies
        csrf_token = client.cookies.get(CSRF_COOKIE_NAME)
        assert csrf_token

        # Safe GET works via HttpOnly cookie without Authorization header
        me_resp = client.get("/api/auth/me")
        assert me_resp.status_code == 200
        assert me_resp.json()["id"] == "cookie-bff-user"

        # Mutating PATCH without X-CSRF-Token is blocked
        patch_no_csrf = client.patch("/api/profile", json={"save_history_consent": True})
        assert patch_no_csrf.status_code == 403
        assert patch_no_csrf.json()["error"]["code"] == "forbidden"

        # Mutating PATCH with wrong X-CSRF-Token is blocked
        patch_bad_csrf = client.patch(
            "/api/profile",
            headers={"X-CSRF-Token": "wrong-csrf"},
            json={"save_history_consent": True},
        )
        assert patch_bad_csrf.status_code == 403

        # Mutating PATCH with valid X-CSRF-Token succeeds
        patch_ok = client.patch(
            "/api/profile",
            headers={"X-CSRF-Token": csrf_token},
            json={"save_history_consent": True},
        )
        assert patch_ok.status_code == 200
        assert patch_ok.json()["save_history_consent"] is True

        # Logout requires CSRF when cookie-authenticated and clears cookies
        logout_no_csrf = client.post("/api/auth/logout")
        assert logout_no_csrf.status_code == 403

        logout_ok = client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_token})
        assert logout_ok.status_code == 200
        assert client.get("/api/auth/me").status_code == 401


@pytest.mark.asyncio
async def test_sec006_rdap_redirect_to_private_ip_blocked() -> None:
    parsed = validate_and_parse_url("https://redirect-ssrf-check.example/path")
    requested_urls: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        requested_urls.append(str(req.url))
        return httpx.Response(
            302,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as hc:
        outcome = await check_domain_age(parsed, get_settings(), http_client=hc)

    assert outcome.status == CheckStatus.UNAVAILABLE
    assert all("169.254.169.254" not in u for u in requested_urls)


def test_sec008_history_search_escapes_sql_like_wildcards(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    u = AuthUser(
        id="like-escape-user",
        email="like@example.com",
        email_verified=True,
        auth_time=int(time.time()),
    )
    monkeypatch.setattr(auth_mod, "decode_supabase_jwt", lambda _t, _s: u)

    with TestClient(app) as client:
        client.post(
            "/api/analyze/text",
            headers={"Authorization": "Bearer tok"},
            json={"content": "Urgent KYC update required at http://sbi-kyc.xyz now."},
        )
        client.post(
            "/api/analyze/text",
            headers={"Authorization": "Bearer tok"},
            json={"content": "Meeting rescheduled to 4 PM tomorrow in room B."},
        )
        r_pct = client.get("/api/scans?q=%25", headers={"Authorization": "Bearer tok"})
        assert r_pct.status_code == 200
        assert r_pct.json()["total"] == 0

        # '_' only matches the scan whose category literally contains '_' (e.g. bank_kyc), not 'unknown'
        r_underscore = client.get("/api/scans?q=_", headers={"Authorization": "Bearer tok"})
        assert r_underscore.status_code == 200
        assert r_underscore.json()["total"] == 1


def test_sec009_security_headers_include_csp() -> None:
    with TestClient(app) as client:
        r = client.get("/api/health")
        assert r.status_code == 200
        assert r.headers.get("content-security-policy") == "default-src 'none'; frame-ancestors 'none'"
        assert r.headers.get("x-content-type-options") == "nosniff"
        assert r.headers.get("x-frame-options") == "DENY"
