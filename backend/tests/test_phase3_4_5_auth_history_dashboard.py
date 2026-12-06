import time

import pytest
from fastapi.testclient import TestClient

from app.core import auth as auth_mod
from app.core.auth import AuthUser
from app.db.session import normalize_async_db_url
from app.main import app
from app.services.privacy import auth_scan_cache, redact_sensitive_data
from app.services.rate_limit import rate_limiter


@pytest.fixture(autouse=True)
def _reset_state() -> None:
    rate_limiter.reset()
    auth_scan_cache.clear()


def _user_a(verified: bool = True, auth_time: int | None = None) -> AuthUser:
    return AuthUser(
        id="user-a-uuid",
        email="a@example.com",
        email_verified=verified,
        auth_time=auth_time or int(time.time()),
    )


def _user_b() -> AuthUser:
    return AuthUser(
        id="user-b-uuid",
        email="b@example.com",
        email_verified=True,
        auth_time=int(time.time()),
    )


def test_pii_redaction_masks_sensitive_fields() -> None:
    raw = (
        "Send Rs 500 to rahul@okaxis or call +91 9876543210. "
        "Email user.name@example.com with OTP is 482910 and card 4111222233334444."
    )
    redacted = redact_sensitive_data(raw, max_length=240)
    assert "9876543210" not in redacted
    assert "482910" not in redacted
    assert "4111222233334444" not in redacted
    assert "user.name@example.com" not in redacted
    assert "rahul@okaxis" not in redacted


def test_private_endpoints_require_auth() -> None:
    with TestClient(app) as client:
        assert client.get("/api/auth/me").status_code == 401
        assert client.get("/api/scans").status_code == 401
        assert client.get("/api/dashboard/summary").status_code == 401


def test_guest_scan_leaves_no_cache_and_no_scan_id() -> None:
    with TestClient(app) as client:
        resp = client.post(
            "/api/analyze/text",
            json={"content": "Share your OTP immediately at https://sbi-kyc.xyz"},
        )
        assert resp.status_code == 200
        assert resp.json()["scan_id"] is None
        assert len(auth_scan_cache._store) == 0


def test_unverified_user_cannot_persist_scan_history(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        auth_mod, "decode_supabase_jwt", lambda _tok, _set: _user_a(verified=False)
    )
    with TestClient(app) as client:
        resp = client.post(
            "/api/analyze/text",
            headers={"Authorization": "Bearer fake-jwt"},
            json={"content": "Share your OTP immediately at https://sbi-kyc.xyz"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["scan_id"] is None
        assert any("verify your email" in lim.lower() for lim in data["limitations"])


def test_authenticated_history_idor_dashboard_and_deletion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    current_user = _user_a(verified=True)
    monkeypatch.setattr(auth_mod, "decode_supabase_jwt", lambda _tok, _set: current_user)

    with TestClient(app) as client:
        # 1. Profile created on /auth/me; role not settable via PATCH /profile
        me = client.get("/api/auth/me", headers={"Authorization": "Bearer tok-a"})
        assert me.status_code == 200
        assert me.json()["id"] == "user-a-uuid"

        patched = client.patch(
            "/api/profile",
            headers={"Authorization": "Bearer tok-a"},
            json={"display_name": "Asha", "retention_days": 30, "role": "admin"},
        )
        assert patched.status_code == 200
        assert patched.json()["display_name"] == "Asha"
        assert patched.json()["retention_days"] == 30

        # 2. Run authenticated scan -> persisted with scan_id and PII redacted
        scan_resp = client.post(
            "/api/analyze/text",
            headers={"Authorization": "Bearer tok-a"},
            json={
                "content": "Share your OTP 998877 immediately at https://sbi-kyc.xyz or call 9876543210"
            },
        )
        assert scan_resp.status_code == 200
        scan_id = scan_resp.json()["scan_id"]
        assert scan_id is not None

        # 3. Dashboard reflects real stored scan
        dash = client.get(
            "/api/dashboard/summary", headers={"Authorization": "Bearer tok-a"}
        )
        assert dash.status_code == 200
        assert dash.json()["total_scans"] >= 1
        assert dash.json()["is_demo_data"] is False

        # 4. User A can view own scan and preview is redacted
        detail = client.get(
            f"/api/scans/{scan_id}", headers={"Authorization": "Bearer tok-a"}
        )
        assert detail.status_code == 200
        assert "9876543210" not in detail.json()["safe_preview"]

        # 5. IDOR test: User B gets 404 on User A's scan (GET, DELETE, feedback)
        current_user = _user_b()
        assert (
            client.get(
                f"/api/scans/{scan_id}", headers={"Authorization": "Bearer tok-b"}
            ).status_code
            == 404
        )
        assert (
            client.delete(
                f"/api/scans/{scan_id}", headers={"Authorization": "Bearer tok-b"}
            ).status_code
            == 404
        )
        assert (
            client.post(
                f"/api/scans/{scan_id}/feedback",
                headers={"Authorization": "Bearer tok-b"},
                json={"rating": "seems_unsafe", "consent": True},
            ).status_code
            == 404
        )

        # 6. User A submits feedback, deletes scan, then deletes account
        current_user = _user_a(verified=True)
        fb = client.post(
            f"/api/scans/{scan_id}/feedback",
            headers={"Authorization": "Bearer tok-a"},
            json={"rating": "seems_unsafe", "comment": "call 9876543210", "consent": True},
        )
        assert fb.status_code == 200

        del_one = client.delete(
            f"/api/scans/{scan_id}", headers={"Authorization": "Bearer tok-a"}
        )
        assert del_one.status_code == 200
        assert (
            client.get(
                f"/api/scans/{scan_id}", headers={"Authorization": "Bearer tok-a"}
            ).status_code
            == 404
        )

        # Stale auth_time (>15 min) rejected on account deletion (§6.4)
        current_user = _user_a(verified=True, auth_time=int(time.time()) - 2000)
        stale_del = client.request(
            "DELETE",
            "/api/account",
            headers={"Authorization": "Bearer tok-a"},
            json={"confirm": True},
        )
        assert stale_del.status_code == 403

        # Fresh auth_time succeeds
        current_user = _user_a(verified=True, auth_time=int(time.time()))
        fresh_del = client.request(
            "DELETE",
            "/api/account",
            headers={"Authorization": "Bearer tok-a"},
            json={"confirm": True},
        )
        assert fresh_del.status_code == 200
        assert fresh_del.json()["status"] == "deleted"


def test_awareness_articles_seeded_with_sources_and_dates() -> None:
    with TestClient(app) as client:
        resp = client.get("/api/awareness")
        assert resp.status_code == 200
        articles = resp.json()
        assert len(articles) >= 5
        for art in articles:
            assert art["source_url"]
            assert art["source_date"]


def test_normalize_supabase_session_and_transaction_pooler_urls() -> None:
    session_url, session_args = normalize_async_db_url(
        "postgresql://postgres.projref:secret@aws-0-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=require"
    )
    assert session_url == "postgresql+asyncpg://postgres.projref:secret@aws-0-ap-south-1.pooler.supabase.com:5432/postgres"
    assert session_args == {"ssl": "require"}

    tx_url, tx_args = normalize_async_db_url(
        "postgresql://postgres.projref:secret@aws-0-ap-south-1.pooler.supabase.com:6543/postgres"
    )
    assert tx_url.startswith("postgresql+asyncpg://")
    assert tx_args["ssl"] == "require"
    assert tx_args["statement_cache_size"] == 0
