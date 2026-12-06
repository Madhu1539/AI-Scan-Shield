"""Table-driven tests for §7.5.3 (Text) and §7.5.5 (URL) decision procedures.

Written prior to scorer implementation per spec §17.1.
"""

from datetime import UTC, datetime

import pytest

from app.core.errors import AppError
from app.schemas.analysis import (
    AIModelIndicator,
    AIModelOutput,
    ProviderResult,
)
from app.schemas.common import (
    CheckStatus,
    CorrelationGroup,
    OverallStatus,
    RiskLevel,
    ScamCategory,
)
from app.services.rules import RuleEngineOutput, RuleMatch
from app.services.scorer import (
    AICheckOutcome,
    DomainAgeOutcome,
    ReputationOutcome,
    UrlLexicalOutcome,
    aggregate_provider_results,
    compute_ai_score,
    compute_text_decision,
    compute_url_decision,
)
from app.services.url_parser import LexicalSignal, validate_and_parse_url


def _make_rule_out(
    score: int = 0,
    floors: list[str] | None = None,
    matches: list[RuleMatch] | None = None,
    urls: list[str] | None = None,
) -> RuleEngineOutput:
    m_list = matches or []
    return RuleEngineOutput(
        language="en",
        extracted_urls=urls or [],
        all_matches=m_list,
        counted_matches=m_list,
        rule_score=score,
        floors_triggered=floors or [],
        primary_category=ScamCategory.PHISHING if score > 0 else ScamCategory.UNKNOWN,
    )


# --- §7.5.1 AI Score Rubric & Correlation Group Deduplication ---


def test_ai_model_output_dedup_and_caps() -> None:
    # Two indicators in same group (coercion_pressure) -> only strongest counts (30)
    # Plus one moderate in lure (15) -> total 45, capped at <=49? Wait: has strong indicator, so no 49 cap.
    ai_out = AIModelOutput(
        category=ScamCategory.FAKE_OFFER,
        category_confidence="high",
        indicators=[
            AIModelIndicator(
                signal_id="threat_arrest_block_legal",
                strength="strong",
                evidence_snippet="account will be blocked",
                explanation="Coercion threat.",
            ),
            AIModelIndicator(
                signal_id="urgency_deadline",
                strength="moderate",
                evidence_snippet="within 10 minutes",
                explanation="Urgency.",
            ),
            AIModelIndicator(
                signal_id="unexpected_reward_refund",
                strength="moderate",
                evidence_snippet="won Rs 5000",
                explanation="Unexpected prize.",
            ),
        ],
        mitigating_factors=[],
        evidence_sufficiency="sufficient",
        summary="Warning signs detected.",
        recommendations=[],
    )
    source_text = "Your account will be blocked within 10 minutes unless you claim won Rs 5000."
    res = compute_ai_score(ai_out, source_text, floors_triggered=[])
    assert res.ai_score == 45
    assert len([i for i in res.indicators if i.counted]) == 2
    assert len([i for i in res.indicators if not i.counted]) == 1


def test_ai_ungrounded_evidence_dropped_and_caps_applied() -> None:
    ai_out = AIModelOutput(
        category=ScamCategory.PHISHING,
        category_confidence="medium",
        indicators=[
            AIModelIndicator(
                signal_id="otp_pin_cvv_password_request",
                strength="strong",
                evidence_snippet="this text does not exist anywhere",
                explanation="Hallucinated snippet.",
            ),
            AIModelIndicator(
                signal_id="urgency_deadline",
                strength="moderate",
                evidence_snippet="act now",
                explanation="Urgency.",
            ),
        ],
        mitigating_factors=[],
        evidence_sufficiency="sufficient",
        summary="Suspicious urgency.",
        recommendations=[],
    )
    res = compute_ai_score(ai_out, "Please act now to review.", floors_triggered=[])
    # Strong hallucinated signal dropped -> only moderate remains -> capped at <= 49 -> 15
    assert res.ai_score == 15
    assert res.dropped_ungrounded_count == 1


def test_ai_insufficient_evidence_yields_null_score() -> None:
    ai_out = AIModelOutput(
        category=ScamCategory.UNKNOWN,
        category_confidence="low",
        indicators=[],
        mitigating_factors=[],
        evidence_sufficiency="insufficient",
        summary="Not enough information.",
        recommendations=[],
    )
    res = compute_ai_score(ai_out, "Hello check this", floors_triggered=[])
    assert res.ai_score is None


# --- §7.5.3 Text/Email Decision Procedure Table ---


@pytest.mark.parametrize(
    ("rules_ok", "rule_score", "floors", "ai_status", "ai_score", "sufficiency", "expected_status", "expected_level", "expected_score", "expect_disagree"),
    [
        # Both complete, agreement -> Low (with verdict_note)
        (True, 0, [], CheckStatus.COMPLETED, 0, "sufficient", OverallStatus.COMPLETED, RiskLevel.LOW, 0, False),
        # Appendix A Scan 1: rules 60, AI 60 -> High (60)
        (True, 60, [], CheckStatus.COMPLETED, 60, "sufficient", OverallStatus.COMPLETED, RiskLevel.HIGH, 60, False),
        # Disagreement >= 40 -> min Medium (25), disagreement flagged
        (True, 50, [], CheckStatus.COMPLETED, 0, "sufficient", OverallStatus.COMPLETED, RiskLevel.MEDIUM, 25, True),
        # Hard floor F1 (50) overrides low AI
        (True, 40, ["F1"], CheckStatus.COMPLETED, 0, "sufficient", OverallStatus.COMPLETED, RiskLevel.HIGH, 50, True),
        # Hard floor F4 (75) -> Critical without gate
        (True, 55, ["F4"], CheckStatus.COMPLETED, 30, "sufficient", OverallStatus.COMPLETED, RiskLevel.CRITICAL, 75, False),
        # AI unavailable, rule_score < 25 -> partial + unable_to_assess (never Low!)
        (True, 10, [], CheckStatus.UNAVAILABLE, None, None, OverallStatus.PARTIAL, RiskLevel.UNABLE_TO_ASSESS, None, False),
        # AI unavailable, rule_score >= 25 -> partial + Medium/High, NO disagreement
        (True, 50, ["F1"], CheckStatus.UNAVAILABLE, None, None, OverallStatus.PARTIAL, RiskLevel.HIGH, 50, False),
        # AI inconclusive (insufficient) and final < 50 -> unable_to_assess
        (True, 20, [], CheckStatus.COMPLETED, None, "insufficient", OverallStatus.UNABLE_TO_ASSESS, RiskLevel.UNABLE_TO_ASSESS, None, False),
        # Rules failed, AI ok < 25 -> unable_to_assess (floor protections not evaluated)
        (False, 0, [], CheckStatus.COMPLETED, 10, "sufficient", OverallStatus.PARTIAL, RiskLevel.UNABLE_TO_ASSESS, None, False),
        # Rules failed, AI ok >= 25 -> partial + Medium
        (False, 0, [], CheckStatus.COMPLETED, 45, "sufficient", OverallStatus.PARTIAL, RiskLevel.MEDIUM, 45, False),
    ],
)
def test_text_decision_table(
    rules_ok: bool,
    rule_score: int,
    floors: list[str],
    ai_status: CheckStatus,
    ai_score: int | None,
    sufficiency: str | None,
    expected_status: OverallStatus,
    expected_level: RiskLevel,
    expected_score: int | None,
    expect_disagree: bool,
) -> None:
    rule_out = _make_rule_out(score=rule_score, floors=floors)
    ai_outcome = AICheckOutcome(
        status=ai_status,
        ai_score=ai_score,
        evidence_sufficiency=sufficiency,
        category=ScamCategory.PHISHING if (ai_score or 0) >= 25 else ScamCategory.UNKNOWN,
        indicators=[],
        recommendations=[],
        summary="Test summary.",
        error_code="not_configured" if ai_status != CheckStatus.COMPLETED else None,
    )
    res = compute_text_decision(
        request_id="req_test123",
        scan_type="text",
        rules_ok=rules_ok,
        rule_out=rule_out if rules_ok else None,
        ai_outcome=ai_outcome,
    )
    assert res.status == expected_status
    assert res.risk_level == expected_level
    assert res.risk_score == expected_score
    assert res.score_breakdown.disagreement is expect_disagree
    if expected_level == RiskLevel.LOW:
        assert res.verdict_note is not None
        assert "not verify" in res.verdict_note.lower()


def test_text_both_core_checks_failed_raises_503() -> None:
    ai_outcome = AICheckOutcome(
        status=CheckStatus.UNAVAILABLE,
        ai_score=None,
        evidence_sufficiency=None,
        category=ScamCategory.UNKNOWN,
        indicators=[],
        recommendations=[],
        summary="",
        error_code="provider_timeout",
    )
    with pytest.raises(AppError) as exc_info:
        compute_text_decision(
            request_id="req_test123",
            scan_type="text",
            rules_ok=False,
            rule_out=None,
            ai_outcome=ai_outcome,
        )
    assert exc_info.value.status_code == 503
    assert exc_info.value.code == "analysis_failed"


# --- §7.5.5 Dedicated URL Scan Decision Table & Worked Examples ---


def _pr(
    provider: str,
    verdict_raw: str,
    match_level: str = "none",
    confidence: str = "high",
    threat_type: str | None = None,
) -> ProviderResult:
    return ProviderResult(
        provider=provider,
        verdict_raw=verdict_raw,  # type: ignore[arg-type]
        match_level=match_level,  # type: ignore[arg-type]
        confidence=confidence,  # type: ignore[arg-type]
        threat_type=threat_type,
        checked_at=datetime.now(UTC),
    )


def test_url_worked_examples_from_spec() -> None:
    # 1. Shortener only; reputation no_match; age >= 30 days -> Low (10), completed + verdict_note
    parsed = validate_and_parse_url("https://bit.ly/test123")
    lex = UrlLexicalOutcome(
        status=CheckStatus.COMPLETED,
        signals=[
            LexicalSignal("shortener", CorrelationGroup.URL_SHORTENER, 10, "bit.ly", "Shortener")
        ],
    )
    rep = ReputationOutcome(
        status=CheckStatus.COMPLETED,
        verdict="no_match",
        provider_results=[_pr("safe_browsing", "no_match")],
    )
    age = DomainAgeOutcome(status=CheckStatus.COMPLETED, domain_age_days=1200)
    r1 = compute_url_decision("req_1", parsed, lex, rep, age)
    assert r1.status == OverallStatus.COMPLETED
    assert r1.risk_level == RiskLevel.LOW
    assert r1.risk_score == 10
    assert r1.verdict_note is not None

    # 2. New domain (< 7 days) only; reputation no_match -> Medium (25) via M1
    parsed2 = validate_and_parse_url("https://freshbrand-new.com")
    r2 = compute_url_decision(
        "req_2",
        parsed2,
        UrlLexicalOutcome(status=CheckStatus.COMPLETED, signals=[]),
        rep,
        DomainAgeOutcome(status=CheckStatus.COMPLETED, domain_age_days=3),
    )
    assert r2.status == OverallStatus.COMPLETED
    assert r2.risk_level == RiskLevel.MEDIUM
    assert r2.risk_score == 25
    assert "M1" in r2.score_breakdown.floors_applied

    # 3. Lookalike (+30) + new domain (< 30 days, +15); no_match -> Medium (45)
    parsed3 = validate_and_parse_url("https://sbi-helpdesk.com")
    r3 = compute_url_decision(
        "req_3",
        parsed3,
        UrlLexicalOutcome(
            status=CheckStatus.COMPLETED,
            signals=[LexicalSignal("lookalike_host", CorrelationGroup.URL_BRAND_IMPERSONATION, 30, "sbi-helpdesk.com", "Lookalike")],
        ),
        rep,
        DomainAgeOutcome(status=CheckStatus.COMPLETED, domain_age_days=15),
    )
    assert r3.risk_level == RiskLevel.MEDIUM
    assert r3.risk_score == 45

    # 4. Lookalike (+30) + new domain <7d (+20) + provider suspicious (+25) = 75 -> Capped at High (74)!
    # Because domain_age does not count toward qualifying groups (only 2 qualifying groups)
    rep_susp = ReputationOutcome(
        status=CheckStatus.COMPLETED,
        verdict="suspicious",
        provider_results=[_pr("urlhaus", "listed_threat", "host", "low", "phishing")],
    )
    r4 = compute_url_decision(
        "req_4",
        parsed3,
        UrlLexicalOutcome(
            status=CheckStatus.COMPLETED,
            signals=[LexicalSignal("lookalike_host", CorrelationGroup.URL_BRAND_IMPERSONATION, 30, "sbi-helpdesk.com", "Lookalike")],
        ),
        rep_susp,
        DomainAgeOutcome(status=CheckStatus.COMPLETED, domain_age_days=2),
    )
    assert r4.risk_level == RiskLevel.HIGH
    assert r4.risk_score == 74
    assert r4.score_breakdown.critical_gate_met is False
    assert "critical_gate_not_met" in r4.score_breakdown.caps_applied

    # 5. Lookalike (30) + userinfo trick (15) + suspicious (25) + suspicious_tld (10) = 80 -> Critical (80)
    # 3 qualifying groups (lookalike, obfuscation, provider) and 2 strong-class (lookalike, provider)
    parsed5 = validate_and_parse_url("https://sbi.co.in@evil-sbi.xyz")
    r5 = compute_url_decision(
        "req_5",
        parsed5,
        UrlLexicalOutcome(
            status=CheckStatus.COMPLETED,
            signals=[
                LexicalSignal("lookalike_host", CorrelationGroup.URL_BRAND_IMPERSONATION, 30, "evil-sbi.xyz", "Lookalike"),
                LexicalSignal("userinfo_trick", CorrelationGroup.URL_OBFUSCATION, 15, "@", "Userinfo"),
                LexicalSignal("suspicious_tld", CorrelationGroup.URL_TLD, 10, ".xyz", "TLD"),
            ],
        ),
        rep_susp,
        DomainAgeOutcome(status=CheckStatus.UNAVAILABLE, domain_age_days=None, error_code="rdap_timeout"),
    )
    assert r5.status == OverallStatus.COMPLETED  # domain_age is non-core!
    assert r5.risk_level == RiskLevel.CRITICAL
    assert r5.risk_score == 80
    assert r5.score_breakdown.critical_gate_met is True

    # 6. No signals; reputation unavailable -> partial -> unable_to_assess
    r6 = compute_url_decision(
        "req_6",
        validate_and_parse_url("https://example.com"),
        UrlLexicalOutcome(status=CheckStatus.COMPLETED, signals=[]),
        ReputationOutcome(status=CheckStatus.UNAVAILABLE, verdict=None, error_code="not_configured"),
        DomainAgeOutcome(status=CheckStatus.UNAVAILABLE, domain_age_days=None, error_code="not_configured"),
    )
    assert r6.status == OverallStatus.PARTIAL
    assert r6.risk_level == RiskLevel.UNABLE_TO_ASSESS
    assert r6.risk_score is None

    # 7. No signals; reputation no_match; domain_age unavailable -> Low, completed, verdict_note
    r7 = compute_url_decision(
        "req_7",
        validate_and_parse_url("https://example.com"),
        UrlLexicalOutcome(status=CheckStatus.COMPLETED, signals=[]),
        rep,
        DomainAgeOutcome(status=CheckStatus.UNAVAILABLE, domain_age_days=None, error_code="rdap_unavailable"),
    )
    assert r7.status == OverallStatus.COMPLETED
    assert r7.risk_level == RiskLevel.LOW
    assert r7.risk_score == 0
    assert r7.verdict_note is not None
    assert any("Domain age could not be determined" in lim for lim in r7.limitations)


def test_provider_aggregation_and_shared_hosting_guard() -> None:
    # Provider A exact_url high vs Provider B no_match -> malicious_confirmed + disagreement
    agg1 = aggregate_provider_results(
        host="evil-site.com",
        provider_results=[
            _pr("safe_browsing", "listed_threat", "exact_url", "high", "SOCIAL_ENGINEERING"),
            _pr("urlhaus", "no_match"),
        ],
    )
    assert agg1.verdict == "malicious_confirmed"
    assert agg1.provider_disagreement is True

    # Shared hosting guard: host-level match on github.io ignored
    agg2 = aggregate_provider_results(
        host="myuser.github.io",
        provider_results=[
            _pr("urlhaus", "listed_threat", "host", "high", "malware_download"),
        ],
    )
    assert agg2.verdict == "no_match"

    # Shared hosting exact_url match on github.io DOES count
    agg3 = aggregate_provider_results(
        host="myuser.github.io",
        provider_results=[
            _pr("safe_browsing", "listed_threat", "exact_url", "high", "SOCIAL_ENGINEERING"),
        ],
    )
    assert agg3.verdict == "malicious_confirmed"

    # Two independent providers high-confidence host match -> malicious_confirmed
    agg4 = aggregate_provider_results(
        host="bad-domain.xyz",
        provider_results=[
            _pr("safe_browsing", "listed_threat", "host", "high", "MALWARE"),
            _pr("urlhaus", "listed_threat", "domain", "high", "malware_download"),
        ],
    )
    assert agg4.verdict == "malicious_confirmed"

    # Single provider host-level match -> suspicious (not malicious_confirmed)
    agg5 = aggregate_provider_results(
        host="bad-domain.xyz",
        provider_results=[
            _pr("urlhaus", "listed_threat", "host", "high", "malware_download"),
        ],
    )
    assert agg5.verdict == "suspicious"
