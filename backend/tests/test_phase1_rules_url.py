import pytest
from fastapi.testclient import TestClient

from app.core.errors import AppError
from app.main import app
from app.services.rate_limit import rate_limiter
from app.services.rules import run_text_rules
from app.services.url_parser import analyze_url_lexical, validate_and_parse_url

client = TestClient(app)


@pytest.fixture(autouse=True)
def _reset_rate_limiter() -> None:
    rate_limiter.reset()


# --- §7.3.2 SSRF and URL-safety acceptance matrix ---


@pytest.mark.parametrize(
    "bad_url",
    [
        "javascript:alert(1)",
        "file:///etc/passwd",
        "data:text/html,<script>alert(1)</script>",
        "ftp://example.com/file",
        "gopher://127.0.0.1:70/_",
        "blob:https://example.com/uuid",
        "http://127.0.0.1/login",
        "http://localhost/admin",
        "http://[::1]/admin",
        "http://0.0.0.0/",
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "http://127.1/",
        "http://[::ffff:127.0.0.1]/",
        "https://example.com:22/",
        "https://example.com:6379/",
        "https://example.com:8080/",
        "https://evil.com\\@sbi.co.in/",
    ],
)
def test_ssrf_and_scheme_blocking(bad_url: str) -> None:
    with pytest.raises(AppError) as exc_info:
        validate_and_parse_url(bad_url)
    assert exc_info.value.status_code == 422
    assert exc_info.value.code == "validation_error"


def test_parser_confusion_userinfo_resolves_real_host() -> None:
    parsed = validate_and_parse_url("https://sbi.co.in@evil.example/kyc")
    assert parsed.ascii_host == "evil.example"
    assert parsed.has_userinfo is True
    signals = analyze_url_lexical(parsed)
    ids = {s.signal_id for s in signals}
    assert "userinfo_trick" in ids


def test_official_brand_domain_not_flagged_as_lookalike() -> None:
    parsed = validate_and_parse_url("https://www.sbi.co.in/web/personal-banking")
    signals = analyze_url_lexical(parsed)
    assert all(s.signal_id != "lookalike_host" for s in signals)


def test_lookalike_brand_domain_flagged() -> None:
    parsed = validate_and_parse_url("http://sbi-kyc-update.xyz/verify")
    signals = analyze_url_lexical(parsed)
    ids = {s.signal_id for s in signals}
    assert "lookalike_host" in ids
    assert "suspicious_tld" in ids


# --- §7.4 EN / HI / Hinglish Rule Engine & Correlation Deduplication ---


def test_benign_bank_alert_with_never_share_otp_scores_zero() -> None:
    out = run_text_rules(
        "Your a/c XX1234 debited Rs 500 on 05-Dec. Never share OTP with anyone. -Bank"
    )
    assert out.rule_score == 0
    assert out.floors_triggered == []


def test_hinglish_kyc_scam_appendix_a_scan_2() -> None:
    out = run_text_rules(
        "Dear customer, aapka SBI account aaj band ho jayega. Turant KYC update karein: http://sbi-kyc-update.xyz"
    )
    assert out.language == "hinglish"
    assert out.rule_score == 100  # 20 + 25 + 25 + 30 = 100
    assert out.primary_category == "kyc_account_block"
    assert "http://sbi-kyc-update.xyz" in out.extracted_urls
    # threat + urgency share coercion_pressure -> only highest (25) counted
    counted_groups = {m.group for m in out.counted_matches}
    assert len(counted_groups) == len(out.counted_matches)


def test_hindi_devanagari_detection_and_digital_arrest_floor_f4() -> None:
    out = run_text_rules(
        "आपका नाम मनी लॉन्ड्रिंग में आया है। तुरंत वीडियो कॉल पर रहें और सुरक्षित खाते में पैसे भेजें।"
    )
    assert out.language == "hi"
    assert out.rule_score >= 45


def test_upi_qr_floor_f3_and_otp_link_floor_f1_and_fee_floor_f2() -> None:
    f1_out = run_text_rules("Share your OTP immediately at https://verify-login.xyz")
    assert "F1" in f1_out.floors_triggered

    f2_out = run_text_rules("Job selected! Pay registration fee of Rs 999 to start training.")
    assert "F2" in f2_out.floors_triggered

    f3_out = run_text_rules("To receive Rs 2000 cashback, scan QR code to receive money now.")
    assert "F3" in f3_out.floors_triggered

    f4_out = run_text_rules("CBI Digital arrest warrant issued. Transfer money to safe account immediately.")
    assert "F4" in f4_out.floors_triggered


def test_api_text_validation() -> None:
    # Too short -> 422
    r_short = client.post("/api/analyze/text", json={"content": "hi"})
    assert r_short.status_code == 422
    assert r_short.json()["error"]["code"] == "validation_error"

    # Too long -> 413
    r_long = client.post("/api/analyze/text", json={"content": "a" * 5001})
    assert r_long.status_code == 413
    assert r_long.json()["error"]["code"] == "payload_too_large"


def test_api_guest_rate_limit() -> None:
    # Valid guest scan (5 allowed/hr)
    for _ in range(5):
        ok = client.post(
            "/api/analyze/text",
            json={
                "content": "You won Rs 50000 cash reward! Claim within 10 minutes by entering bank details.",
                "scan_type": "text",
            },
        )
        assert ok.status_code == 200
        data = ok.json()
        assert data["scan_id"] is None  # Guest scan never persisted
        assert data["risk_score"] >= 50

    # 6th request -> 429 rate_limited with Retry-After header
    r_limit = client.post(
        "/api/analyze/text",
        json={"content": "Another suspicious message over guest limit."},
    )
    assert r_limit.status_code == 429
    assert r_limit.json()["error"]["code"] == "rate_limited"
    assert "Retry-After" in r_limit.headers
