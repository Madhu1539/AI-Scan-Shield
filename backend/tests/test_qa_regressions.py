import asyncio
import logging
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from app.core import auth as auth_mod
from app.core.auth import AuthUser
from app.core.config import get_settings
from app.main import app
from app.services.privacy import auth_scan_cache, redact_sensitive_data, strip_url_query_for_storage
from app.services.rate_limit import rate_limiter
from app.services.rules import run_text_rules
from app.services.url_parser import analyze_url_lexical, validate_and_parse_url
from app.services.url_reputation import check_url_reputation


@pytest.fixture(autouse=True)
def _reset() -> None:
    rate_limiter.reset()
    auth_scan_cache.clear()


def test_bug01_xff_spoofing_ignored_from_untrusted_client() -> None:
    with TestClient(app) as client:
        statuses = [
            client.post(
                "/api/analyze/text",
                headers={"X-Forwarded-For": f"203.0.113.{i + 1}"},
                json={"content": "Urgent KYC update required at http://sbi-kyc.xyz now."},
            ).status_code
            for i in range(6)
        ]
        assert statuses[:5] == [200, 200, 200, 200, 200]
        assert statuses[5] == 429


def test_bug02_concurrent_first_login_profile_creation_no_500(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    u = AuthUser(
        id="concurrent-race-user-01",
        email="race@example.com",
        email_verified=True,
        auth_time=int(time.time()),
    )
    monkeypatch.setattr(auth_mod, "decode_supabase_jwt", lambda _t, _s: u)

    async def _run() -> list[int]:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
            r1, r2 = await asyncio.gather(
                ac.get("/api/auth/me", headers={"Authorization": "Bearer tok"}),
                ac.get("/api/auth/me", headers={"Authorization": "Bearer tok"}),
            )
            return [r1.status_code, r2.status_code]

    with TestClient(app):  # ensure tables exist via lifespan
        codes = asyncio.run(_run())
        assert codes == [200, 200]


@pytest.mark.asyncio
async def test_bug03_safe_browsing_key_passed_via_header_not_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret_key = "AIzaFakeSecretKeyForHeaderCheck123"  # noqa: S105
    settings = get_settings().model_copy(update={"safe_browsing_api_key": secret_key})
    parsed = validate_and_parse_url("https://header-key-check.example/test")

    def handler(req: httpx.Request) -> httpx.Response:
        assert "key=" not in str(req.url)
        assert req.headers.get("X-Goog-Api-Key") == secret_key
        logging.getLogger("httpx").info("HTTP Request: %s %s", req.method, req.url)
        return httpx.Response(200, json={})

    with caplog.at_level(logging.INFO):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as hc:
            await check_url_reputation(parsed, settings, http_client=hc)

    assert all(secret_key not in rec.getMessage() for rec in caplog.records)


def test_bug04_otp_negation_clause_scoped_cannot_bypass_f1() -> None:
    msg = (
        "Bank Security Notice: Never share OTP with unknown callers. "
        "However, to cancel this unauthorized debit, share your OTP here at https://sbi-cancel-debit.xyz"
    )
    out = run_text_rules(msg)
    ids = {m.signal_id for m in out.all_matches}
    assert "otp_pin_cvv_password_request" in ids
    assert "F1" in out.floors_triggered


def test_bug05_idn_cyrillic_homoglyph_detected_as_lookalike() -> None:
    parsed = validate_and_parse_url("https://\u0430mazon.in/login")
    signals = analyze_url_lexical(parsed)
    assert any(s.signal_id == "lookalike_host" for s in signals)


def test_bug06_degraded_partial_result_not_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    u = AuthUser(
        id="qa-partial-cache-user",
        email="partial@example.com",
        email_verified=True,
        auth_time=int(time.time()),
    )
    monkeypatch.setattr(auth_mod, "decode_supabase_jwt", lambda _t, _s: u)
    with TestClient(app) as client:
        r = client.post(
            "/api/analyze/text",
            headers={"Authorization": "Bearer tok"},
            json={"content": "Urgent KYC update required at http://sbi-kyc.xyz now."},
        )
        assert r.status_code == 200
        assert r.json()["status"] == "partial"
        assert len(auth_scan_cache._store) == 0


def test_bug07_pii_redaction_passwords_short_upi_and_url_query() -> None:
    msg = "Login password is MySecretPass99! Send Rs 100 to a@okaxis"
    red = redact_sensitive_data(msg, max_length=240)
    assert "MySecretPass99!" not in red
    assert "a@okaxis" not in red
    assert strip_url_query_for_storage("https://example.com/reset?token=secret123#frag") == "https://example.com/reset"


def test_bug08_oversized_text_above_10000_returns_413() -> None:
    with TestClient(app) as client:
        r = client.post("/api/analyze/text", json={"content": "a" * 10001})
        assert r.status_code == 413
        assert r.json()["error"]["code"] == "payload_too_large"
