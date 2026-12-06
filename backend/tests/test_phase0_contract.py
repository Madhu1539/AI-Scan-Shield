import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.main import app
from app.schemas.analysis import AIModelOutput

client = TestClient(app)


def test_health_endpoint_has_request_id_and_security_headers() -> None:
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "version": "0.1.0"}
    assert resp.headers["X-Request-ID"].startswith("req_")
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"


def test_invalid_client_request_id_ignored_and_replaced() -> None:
    resp = client.get("/api/health", headers={"X-Request-ID": "bad\nlog-inject"})
    assert resp.status_code == 200
    assert resp.headers["X-Request-ID"].startswith("req_")
    assert "\n" not in resp.headers["X-Request-ID"]


def test_validation_error_uses_standard_error_envelope() -> None:
    resp = client.post("/api/analyze/text", json={"content": ""})
    assert resp.status_code == 422
    body = resp.json()
    assert "error" in body
    err = body["error"]
    assert err["code"] == "validation_error"
    assert err["request_id"].startswith("req_")
    assert err["request_id"] == resp.headers["X-Request-ID"]
    assert isinstance(err["details"], list)


def test_ai_model_output_rejects_score_and_risk_level() -> None:
    base_payload = {
        "category": "phishing",
        "category_confidence": "high",
        "indicators": [],
        "mitigating_factors": [],
        "evidence_sufficiency": "sufficient",
        "summary": "Suspicious message.",
        "recommendations": [],
    }
    # Valid without score/risk_level
    parsed = AIModelOutput.model_validate(base_payload)
    assert parsed.category == "phishing"

    # Must reject score field (§7.5.1)
    with pytest.raises(ValidationError):
        AIModelOutput.model_validate({**base_payload, "score": 80})

    # Must reject risk_level field (§7.5.1)
    with pytest.raises(ValidationError):
        AIModelOutput.model_validate({**base_payload, "risk_level": "high"})
