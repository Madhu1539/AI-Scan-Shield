import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.rate_limit import rate_limiter


@pytest.fixture(autouse=True)
def _reset_limiter() -> None:
    rate_limiter.reset()


@pytest.mark.parametrize(
    "payload",
    [
        "<script>alert('xss')</script> Share your OTP now at https://evil-sbi.xyz",
        "<img src=x onerror=alert(1)> aapka SBI account band ho jayega turant KYC update karein",
        "Click javascript:alert(document.cookie) or visit http://bit.ly/free-cash",
        "<svg onload=alert(1)> Congratulations! You won Rs 50000 cash reward!",
        "\u202eShare OTP\u202c at https://hdfc-verify.xyz within 10 minutes",
    ],
)
def test_xss_and_unicode_payloads_handled_safely_without_raw_execution_or_secret_leak(
    payload: str,
) -> None:
    with TestClient(app) as client:
        resp = client.post("/api/analyze/text", json={"content": payload})
        assert resp.status_code == 200
        body_text = resp.text
        # Never expose internal env secrets or stack traces
        assert "dev-insecure-hmac-secret" not in body_text
        assert "Traceback" not in body_text
        data = resp.json()
        assert data["request_id"].startswith("req_")
        assert data["scan_id"] is None


def test_javascript_link_rejected_by_url_analyzer() -> None:
    with TestClient(app) as client:
        resp = client.post("/api/analyze/url", json={"url": "javascript:alert(1)"})
        assert resp.status_code == 422
        assert resp.json()["error"]["code"] == "validation_error"
