import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal

from app.core.errors import AppError
from app.schemas.analysis import (
    AIModelIndicator,
    AIModelOutput,
    AnalysisResult,
    CheckDetails,
    CheckResult,
    Indicator,
    ModelMetadata,
    ProviderResult,
    Recommendation,
    ScoreBlend,
    ScoreBreakdown,
)
from app.schemas.common import (
    QUALIFYING_GROUPS,
    SIGNAL_TAXONOMY,
    CheckStatus,
    CorrelationGroup,
    ErrorCode,
    OverallStatus,
    RiskLevel,
    ScamCategory,
    ScanType,
)
from app.services.recommendations import (
    build_default_recommendations,
    get_low_verdict_note,
    get_unable_to_assess_summary,
)
from app.services.rules import RuleEngineOutput, _evidence_overlap_ratio
from app.services.url_parser import LexicalSignal, ParsedSafeURL

SHARED_HOSTING_PLATFORMS: frozenset[str] = frozenset(
    {
        "github.io",
        "blogspot.com",
        "pages.dev",
        "vercel.app",
        "docs.google.com",
        "drive.google.com",
        "sites.google.com",
        "netlify.app",
        "herokuapp.com",
        "workers.dev",
        "web.app",
        "firebaseapp.com",
    }
)

FLOOR_VALUES: dict[str, int] = {
    "F1": 50,
    "F2": 50,
    "F3": 50,
    "F4": 75,
    "F5": 75,
    "M1": 25,
}

AI_STRENGTH_POINTS: dict[str, int] = {
    "strong": 30,
    "moderate": 15,
    "weak": 5,
}

SAFE_CLAIM_WORDS_RE = re.compile(
    r"(?i)\b(100%\s*safe|verified\s*safe|guaranteed\s*safe|completely\s*genuine|definitely\s*safe|safe\s*website)\b"
)


def risk_level_from_score(score: int | None) -> RiskLevel:
    if score is None:
        return RiskLevel.UNABLE_TO_ASSESS
    if score <= 24:
        return RiskLevel.LOW
    if score <= 49:
        return RiskLevel.MEDIUM
    if score <= 74:
        return RiskLevel.HIGH
    return RiskLevel.CRITICAL


def _strength_to_severity(strength: str) -> Literal["low", "medium", "high", "critical"]:
    if strength == "strong":
        return "high"
    if strength == "moderate":
        return "medium"
    return "low"


def _weight_to_severity(weight: int) -> Literal["low", "medium", "high", "critical"]:
    if weight >= 35:
        return "critical"
    if weight >= 25:
        return "high"
    if weight >= 15:
        return "medium"
    return "low"


def _is_evidence_grounded(snippet: str, source_text: str) -> bool:
    clean_snip = re.sub(r"\s+", " ", snippet.strip().lower())
    clean_src = re.sub(r"\s+", " ", source_text.strip().lower())
    if not clean_snip or len(clean_snip) < 2:
        return False
    return clean_snip in clean_src


@dataclass
class AIScoreComputation:
    ai_score: int | None
    indicators: list[Indicator]
    counted_groups: set[CorrelationGroup]
    strong_counted_count: int
    caps_applied: list[str]
    dropped_ungrounded_count: int


def compute_ai_score(
    ai_output: AIModelOutput,
    source_text: str,
    floors_triggered: list[str],
) -> AIScoreComputation:
    """Compute ai_score deterministically from graded AI signals (§7.5.1)."""
    grounded: list[tuple[AIModelIndicator, str, CorrelationGroup, int]] = []
    dropped = 0

    for item in ai_output.indicators:
        if not _is_evidence_grounded(item.evidence_snippet, source_text):
            dropped += 1
            continue
        mapped_id = item.signal_id if item.signal_id in SIGNAL_TAXONOMY else "other_weak"
        group = SIGNAL_TAXONOMY[mapped_id][0]
        pts = AI_STRENGTH_POINTS[item.strength]
        grounded.append((item, mapped_id, group, pts))

    # Deduplicate per correlation group: keep strongest per group
    best_per_group: dict[CorrelationGroup, tuple[AIModelIndicator, str, CorrelationGroup, int]] = {}
    for entry in grounded:
        grp = entry[2]
        prev = best_per_group.get(grp)
        if prev is None or entry[3] > prev[3]:
            best_per_group[grp] = entry

    # Overlapping evidence across different groups (>=50% of shorter snippet -> keep higher points)
    candidates = sorted(best_per_group.values(), key=lambda e: e[3], reverse=True)
    counted_entries: list[tuple[AIModelIndicator, str, CorrelationGroup, int]] = []
    for cand in candidates:
        overlaps = any(
            _evidence_overlap_ratio(cand[0].evidence_snippet, kept[0].evidence_snippet) >= 0.5
            for kept in counted_entries
        )
        if not overlaps:
            counted_entries.append(cand)

    counted_ids = {(e[1], e[0].evidence_snippet) for e in counted_entries}
    indicators: list[Indicator] = []
    for item, mapped_id, group, _pts in grounded:
        is_counted = (mapped_id, item.evidence_snippet) in counted_ids
        indicators.append(
            Indicator(
                type=mapped_id,
                group=group,
                counted=is_counted,
                severity=_strength_to_severity(item.strength),
                evidence_snippet=item.evidence_snippet,
                explanation=item.explanation,
                source="ai",
            )
        )

    has_strong = any(e[0].strength == "strong" for e in counted_entries)
    strong_count = sum(1 for e in counted_entries if e[0].strength == "strong")
    counted_groups = {e[2] for e in counted_entries}

    if ai_output.evidence_sufficiency == "insufficient":
        return AIScoreComputation(
            ai_score=None,
            indicators=indicators,
            counted_groups=counted_groups,
            strong_counted_count=strong_count,
            caps_applied=["ai_evidence_insufficient"],
            dropped_ungrounded_count=dropped,
        )

    raw_score = sum(e[3] for e in counted_entries)
    mitigation = 0
    if not has_strong and not floors_triggered:
        mitigation = min(20, 10 * len(ai_output.mitigating_factors))

    score = max(0, min(100, raw_score - mitigation))
    caps: list[str] = []
    if not has_strong and score > 49:
        score = 49
        caps.append("ai_no_strong_indicator_cap_49")
    if ai_output.evidence_sufficiency == "limited" and score > 49:
        score = 49
        caps.append("ai_limited_evidence_cap_49")

    return AIScoreComputation(
        ai_score=score,
        indicators=indicators,
        counted_groups=counted_groups,
        strong_counted_count=strong_count,
        caps_applied=caps,
        dropped_ungrounded_count=dropped,
    )


@dataclass
class AICheckOutcome:
    status: CheckStatus
    ai_score: int | None
    evidence_sufficiency: str | None
    category: ScamCategory
    indicators: list[Indicator] = field(default_factory=list)
    recommendations: list[Recommendation] = field(default_factory=list)
    summary: str = ""
    counted_groups: set[CorrelationGroup] = field(default_factory=set)
    strong_counted_count: int = 0
    caps_applied: list[str] = field(default_factory=list)
    provider: str | None = "gemini"
    model: str | None = None
    error_code: str | None = None


def _evaluate_critical_gate(
    counted_groups: set[CorrelationGroup],
    total_strong_signals: int,
    final_score: int,
    bypass_gate: bool,
    caps_applied: list[str],
) -> tuple[int, set[CorrelationGroup], bool]:
    """Enforce §7.5.4 critical gate across text and URL decision procedures."""
    qualifying_groups = {g for g in counted_groups if g in QUALIFYING_GROUPS}
    gate_met = len(qualifying_groups) >= 3 and total_strong_signals >= 2
    if final_score >= 75 and not bypass_gate and not gate_met:
        final_score = 74
        caps_applied.append("critical_gate_not_met")
    return final_score, qualifying_groups, gate_met


def _blend_text_scores(
    rules_ok: bool,
    rule_score: int | None,
    ai_ok: bool,
    ai_score: int | None,
    ai_outcome: AICheckOutcome,
    floor_val: int,
) -> tuple[int, bool, list[str]]:
    """Combine deterministic rule and AI scores with §7.5.3 disagreement & fallback handling."""
    limitations: list[str] = []
    disagreement = False

    if rules_ok and ai_ok:
        assert rule_score is not None and ai_score is not None
        combined = round(0.4 * rule_score + 0.6 * ai_score)
        if abs(rule_score - ai_score) >= 40:
            combined = max(combined, 25)
            disagreement = True
            limitations.append("Signals disagree; verify independently.")
    elif rules_ok:
        assert rule_score is not None
        combined = rule_score
        if ai_outcome.status == CheckStatus.UNAVAILABLE:
            limitations.append("AI assessment could not run; verdict is based on deterministic rules only.")
        elif ai_outcome.status == CheckStatus.FAILED:
            limitations.append("AI assessment failed validation; verdict is based on deterministic rules only.")
        elif ai_outcome.evidence_sufficiency == "insufficient":
            limitations.append("AI marked the submitted text as having insufficient evidence.")
    else:
        assert ai_score is not None
        combined = ai_score
        limitations.append("Deterministic rule engine failed; hard-floor protections were not evaluated.")

    return max(combined, floor_val), disagreement, limitations


def _resolve_text_coverage(
    full_core_coverage: bool,
    rules_ok: bool,
    ai_ok: bool,
    final_score: int,
    ai_outcome: AICheckOutcome,
) -> tuple[
    OverallStatus,
    Literal["insufficient_content", "core_check_incomplete", "ai_inconclusive"] | None,
    int | None,
    RiskLevel,
]:
    """Apply §7.5.3, §8.1, and §8.2 coverage and insufficient-evidence status rules."""
    if not full_core_coverage and final_score < 25:
        if ai_outcome.evidence_sufficiency == "insufficient":
            return OverallStatus.UNABLE_TO_ASSESS, "ai_inconclusive", None, RiskLevel.UNABLE_TO_ASSESS
        status = OverallStatus.PARTIAL if (rules_ok or ai_ok) else OverallStatus.UNABLE_TO_ASSESS
        return status, "core_check_incomplete", None, RiskLevel.UNABLE_TO_ASSESS
    if ai_outcome.evidence_sufficiency == "insufficient" and final_score < 50:
        return OverallStatus.UNABLE_TO_ASSESS, "ai_inconclusive", None, RiskLevel.UNABLE_TO_ASSESS
    status = OverallStatus.COMPLETED if full_core_coverage else OverallStatus.PARTIAL
    return status, None, final_score, risk_level_from_score(final_score)


def _build_text_indicators(
    rules_ok: bool,
    rule_out: RuleEngineOutput | None,
    ai_outcome: AICheckOutcome,
) -> list[Indicator]:
    """Collect and deduplicate counted/uncounted rule and AI indicators."""
    indicators: list[Indicator] = []
    if rules_ok and rule_out:
        counted_set = {(m.signal_id, m.evidence_snippet) for m in rule_out.counted_matches}
        for m in rule_out.all_matches:
            indicators.append(
                Indicator(
                    type=m.signal_id,
                    group=m.group,
                    counted=(m.signal_id, m.evidence_snippet) in counted_set,
                    severity=_weight_to_severity(m.weight),
                    evidence_snippet=m.evidence_snippet,
                    explanation=m.explanation,
                    source="lexical" if m.source == "lexical" else "rule",
                )
            )
    indicators.extend(ai_outcome.indicators)
    return indicators


def _build_text_checks(
    now: datetime,
    rules_ok: bool,
    rule_out: RuleEngineOutput | None,
    ai_outcome: AICheckOutcome,
    extracted_urls: list[str],
    limitations: list[str],
) -> list[CheckResult]:
    """Construct §7.3.1 CheckResult telemetry entries for text/email scans."""
    ai_summary = (
        f"{len(ai_outcome.indicators)} grounded signal(s)"
        if ai_outcome.status == CheckStatus.COMPLETED
        else (
            "AI assessment unavailable"
            if ai_outcome.status == CheckStatus.UNAVAILABLE
            else "AI assessment failed validation"
        )
    )
    checks: list[CheckResult] = [
        CheckResult(
            check_name="text_rules",
            status=CheckStatus.COMPLETED if rules_ok else CheckStatus.FAILED,
            core=True,
            result_summary=(
                f"{len(rule_out.counted_matches)} counted signal(s)"
                if (rules_ok and rule_out)
                else "Rule engine error"
            ),
            provider="internal",
            error_code=None if rules_ok else "internal_error",
            checked_at=now if rules_ok else None,
        ),
        CheckResult(
            check_name="ai_assessment",
            status=ai_outcome.status,
            core=True,
            result_summary=ai_summary,
            provider=ai_outcome.provider,
            error_code=ai_outcome.error_code,
            checked_at=now if ai_outcome.status == CheckStatus.COMPLETED else None,
        ),
    ]
    if extracted_urls:
        checks.extend(
            [
                CheckResult(
                    check_name="url_lexical",
                    status=CheckStatus.COMPLETED,
                    core=False,
                    result_summary=f"{len(extracted_urls)} URL(s) parsed lexically",
                    provider="internal",
                    checked_at=now,
                    details=CheckDetails(extracted_urls=extracted_urls),
                ),
                CheckResult(
                    check_name="url_reputation",
                    status=CheckStatus.NOT_APPLICABLE,
                    core=False,
                    result_summary="Linked URL(s) were not checked against reputation sources in a text scan",
                    provider=None,
                    checked_at=None,
                ),
            ]
        )
        limitations.append("The linked website was not checked.")
    else:
        checks.append(
            CheckResult(
                check_name="url_lexical",
                status=CheckStatus.NOT_APPLICABLE,
                core=False,
                result_summary="No URLs found in the submitted text",
                provider="internal",
                checked_at=None,
            )
        )
    return checks


def _resolve_text_narrative(
    risk_level: RiskLevel,
    category: ScamCategory,
    scan_type: Literal["text", "email"],
    lang: str,
    ai_ok: bool,
    ai_outcome: AICheckOutcome,
    limitations: list[str],
) -> tuple[str, str | None, list[str]]:
    """Select §7.5.1 / §8 summary, verdict note, and recommendations."""
    verdict_note: str | None = None
    if risk_level == RiskLevel.UNABLE_TO_ASSESS:
        summary = get_unable_to_assess_summary(lang)
        if not limitations:
            limitations.append("Not all core checks completed or the text lacked sufficient context.")
    elif risk_level == RiskLevel.LOW:
        verdict_note = get_low_verdict_note(ScanType(scan_type), lang)
        summary = (
            "No major scam indicators were found in the submitted text. "
            "This is a risk assessment, not verification that the sender is genuine."
        )
        limitations.append(
            "The sender cannot be verified from the message content; no major indicators found does not mean the message is genuine."
        )
    elif ai_ok and ai_outcome.summary and not SAFE_CLAIM_WORDS_RE.search(ai_outcome.summary):
        summary = ai_outcome.summary
    else:
        summary = (
            f"Detected {risk_level.value}-level risk indicators ({category.value.replace('_', ' ')}). "
            "This is a risk indicator, not a guarantee."
        )

    recommendations = (
        ai_outcome.recommendations
        if (ai_ok and ai_outcome.recommendations and risk_level != RiskLevel.UNABLE_TO_ASSESS)
        else build_default_recommendations(risk_level, category, ScanType(scan_type))
    )
    return summary, verdict_note, recommendations


def compute_text_decision(
    request_id: str,
    scan_type: Literal["text", "email"],
    rules_ok: bool,
    rule_out: RuleEngineOutput | None,
    ai_outcome: AICheckOutcome,
    prompt_version: str = "p1.0",
    rules_version: str = "r1.0",
    scoring_version: str = "s1.1",
) -> AnalysisResult:
    """Formal §7.5.3 decision procedure for text and email scans."""
    now = datetime.now(UTC)
    ai_ok = ai_outcome.status == CheckStatus.COMPLETED and ai_outcome.ai_score is not None

    if not rules_ok and not ai_ok:
        raise AppError(
            status_code=503,
            code=ErrorCode.ANALYSIS_FAILED,
            message="Analysis could not be completed right now. Your input is preserved; please try again.",
        )

    rule_score = rule_out.rule_score if (rules_ok and rule_out) else None
    ai_score = ai_outcome.ai_score if ai_ok else None
    floors_triggered = list(rule_out.floors_triggered) if (rules_ok and rule_out) else []
    floor_val = max((FLOOR_VALUES[f] for f in floors_triggered), default=0)
    caps_applied = list(ai_outcome.caps_applied)

    final_score, disagreement, limitations = _blend_text_scores(
        rules_ok, rule_score, ai_ok, ai_score, ai_outcome, floor_val
    )

    rule_groups = {m.group for m in rule_out.counted_matches} if (rules_ok and rule_out) else set()
    all_counted_groups = rule_groups | ai_outcome.counted_groups
    rule_strong_count = (
        sum(1 for m in rule_out.counted_matches if m.weight >= 25)
        if (rules_ok and rule_out)
        else 0
    )
    strong_groups: set[CorrelationGroup] = {
        *(m.group for m in (rule_out.counted_matches if (rules_ok and rule_out) else []) if m.weight >= 25),
        *(ind.group for ind in ai_outcome.indicators if ind.counted and ind.severity in {"high", "critical"}),
    }
    total_strong_signals = max(len(strong_groups), rule_strong_count, ai_outcome.strong_counted_count)
    final_score, qualifying_groups, gate_met = _evaluate_critical_gate(
        all_counted_groups,
        total_strong_signals,
        final_score,
        any(f in {"F4", "F5"} for f in floors_triggered),
        caps_applied,
    )

    full_core_coverage = rules_ok and ai_ok
    status, reason, final_score_out, risk_level = _resolve_text_coverage(
        full_core_coverage, rules_ok, ai_ok, final_score, ai_outcome
    )
    indicators = _build_text_indicators(rules_ok, rule_out, ai_outcome)

    if risk_level in {RiskLevel.UNABLE_TO_ASSESS, RiskLevel.LOW}:
        category = ScamCategory.UNKNOWN
    elif rules_ok and rule_out and rule_out.primary_category != ScamCategory.UNKNOWN:
        category = rule_out.primary_category
    elif ai_ok and ai_outcome.category != ScamCategory.UNKNOWN:
        category = ai_outcome.category
    else:
        category = ScamCategory.UNKNOWN

    lang = rule_out.language if (rules_ok and rule_out) else "en"
    extracted_urls = rule_out.extracted_urls if (rules_ok and rule_out) else []
    checks = _build_text_checks(now, rules_ok, rule_out, ai_outcome, extracted_urls, limitations)
    summary, verdict_note, recommendations = _resolve_text_narrative(
        risk_level, category, scan_type, lang, ai_ok, ai_outcome, limitations
    )

    return AnalysisResult(
        scan_id=None,
        request_id=request_id,
        scan_type=ScanType(scan_type),
        status=status,
        reason=reason,
        risk_score=final_score_out,
        risk_level=risk_level,
        primary_category=category,
        language=lang,
        summary=summary,
        verdict_note=verdict_note,
        score_breakdown=ScoreBreakdown(
            scoring_version=scoring_version,
            rule_score=rule_score,
            ai_score=ai_score,
            blend=ScoreBlend(rules=0.4, ai=0.6) if full_core_coverage else None,
            floors_applied=floors_triggered,
            caps_applied=caps_applied,
            disagreement=disagreement,
            critical_gate_met=gate_met,
            signal_groups_counted=sorted(all_counted_groups, key=str),
            qualifying_group_count=len(qualifying_groups),
            provider_disagreement=False,
        ),
        indicators=indicators,
        recommendations=recommendations,
        checks=checks,
        limitations=list(dict.fromkeys(limitations)),
        extracted_urls=extracted_urls,
        model_metadata=ModelMetadata(
            provider=ai_outcome.provider if ai_ok else None,
            model=ai_outcome.model if ai_ok else None,
            prompt_version=prompt_version,
            rules_version=rules_version,
            scoring_version=scoring_version,
            timestamp=now,
        ),
    )


# --- §7.5.5 Dedicated URL Scan Aggregation & Decision Procedure ---


@dataclass
class UrlLexicalOutcome:
    status: CheckStatus
    signals: list[LexicalSignal] = field(default_factory=list)
    error_code: str | None = None


@dataclass
class ReputationAggregation:
    verdict: Literal["malicious_confirmed", "suspicious", "no_match"]
    provider_disagreement: bool
    effective_results: list[ProviderResult]
    disagreement_note: str | None = None


@dataclass
class ReputationOutcome:
    status: CheckStatus
    verdict: Literal["malicious_confirmed", "suspicious", "no_match"] | None = None
    provider_results: list[ProviderResult] = field(default_factory=list)
    unavailable_providers: list[str] = field(default_factory=list)
    error_code: str | None = None


@dataclass
class DomainAgeOutcome:
    status: CheckStatus
    domain_age_days: int | None = None
    registrar: str | None = None
    error_code: str | None = None


def _is_shared_hosting(host: str) -> bool:
    h = host.lower()
    return any(h == p or h.endswith(f".{p}") for p in SHARED_HOSTING_PLATFORMS)


def aggregate_provider_results(
    host: str, provider_results: list[ProviderResult]
) -> ReputationAggregation:
    """Aggregate normalized reputation provider results with shared-hosting guard (§7.5.5)."""
    shared_host = _is_shared_hosting(host)
    flagged: list[ProviderResult] = []
    clean: list[ProviderResult] = []

    for pr in provider_results:
        if pr.verdict_raw == "no_match":
            clean.append(pr)
            continue
        # Shared-hosting guard: host- or domain-level matches never count on multi-tenant platforms
        if shared_host and pr.match_level in {"host", "domain"}:
            clean.append(
                ProviderResult(
                    provider=pr.provider,
                    verdict_raw="no_match",
                    match_level="none",
                    confidence=pr.confidence,
                    threat_type=None,
                    review_url=pr.review_url,
                    checked_at=pr.checked_at,
                )
            )
            continue
        flagged.append(pr)

    provider_disagreement = bool(flagged) and bool(clean)
    disagreement_note: str | None = None
    if provider_disagreement:
        flagged_names = ", ".join(p.provider for p in flagged)
        clean_names = ", ".join(p.provider for p in clean)
        disagreement_note = f"Flagged by {flagged_names}; not listed by {clean_names}."

    if not flagged:
        return ReputationAggregation(
            verdict="no_match",
            provider_disagreement=False,
            effective_results=provider_results,
        )

    exact_high = any(
        p.verdict_raw == "listed_threat" and p.match_level == "exact_url" and p.confidence == "high"
        for p in flagged
    )
    high_host_domain_providers = {
        p.provider
        for p in flagged
        if p.verdict_raw == "listed_threat"
        and p.match_level in {"host", "domain"}
        and p.confidence == "high"
    }
    if exact_high or len(high_host_domain_providers) >= 2:
        verdict: Literal["malicious_confirmed", "suspicious", "no_match"] = "malicious_confirmed"
    else:
        verdict = "suspicious"

    return ReputationAggregation(
        verdict=verdict,
        provider_disagreement=provider_disagreement,
        effective_results=provider_results,
        disagreement_note=disagreement_note,
    )


def _score_url_lexical(
    lex_ok: bool,
    lexical_outcome: UrlLexicalOutcome,
    indicators: list[Indicator],
    counted_groups: set[CorrelationGroup],
    limitations: list[str],
) -> tuple[int, int]:
    """Accumulate highest-weight lexical indicator per correlation group."""
    if not lex_ok:
        limitations.append("Lexical URL inspection could not be completed.")
        return 0, 0

    best_lex: dict[CorrelationGroup, LexicalSignal] = {}
    for sig in lexical_outcome.signals:
        prev = best_lex.get(sig.group)
        if prev is None or sig.weight > prev.weight:
            best_lex[sig.group] = sig

    lexical_score = 0
    strong_group_count = 0
    for sig in lexical_outcome.signals:
        is_counted = best_lex.get(sig.group) == sig
        if is_counted:
            lexical_score += sig.weight
            counted_groups.add(sig.group)
            if sig.weight >= 25:
                strong_group_count += 1
        indicators.append(
            Indicator(
                type=sig.signal_id,
                group=sig.group,
                counted=is_counted,
                severity=_weight_to_severity(sig.weight),
                evidence_snippet=sig.evidence_snippet,
                explanation=sig.explanation,
                source="lexical",
            )
        )
    return lexical_score, strong_group_count


def _score_domain_age(
    domain_age_outcome: DomainAgeOutcome,
    indicators: list[Indicator],
    counted_groups: set[CorrelationGroup],
    floors_applied: list[str],
    limitations: list[str],
) -> int:
    """Evaluate best-effort domain registration age signal."""
    if domain_age_outcome.status != CheckStatus.COMPLETED or domain_age_outcome.domain_age_days is None:
        limitations.append("Domain age could not be determined.")
        return 0

    days = domain_age_outcome.domain_age_days
    if days >= 30:
        return 0

    is_very_new = days < 7
    floors_applied.append("M1")
    counted_groups.add(CorrelationGroup.DOMAIN_AGE)
    indicators.append(
        Indicator(
            type="domain_age_lt_7d" if is_very_new else "domain_age_lt_30d",
            group=CorrelationGroup.DOMAIN_AGE,
            counted=True,
            severity="medium",
            evidence_snippet=f"Domain age: {days} day(s)",
            explanation=(
                "Domain was registered less than 7 days ago."
                if is_very_new
                else "Domain was registered less than 30 days ago."
            ),
            source="rule",
        )
    )
    return 20 if is_very_new else 15


def _score_url_reputation(
    rep_ok: bool,
    ascii_host: str,
    reputation_outcome: ReputationOutcome,
    indicators: list[Indicator],
    counted_groups: set[CorrelationGroup],
    floors_applied: list[str],
    limitations: list[str],
) -> tuple[int, bool, int]:
    """Aggregate external reputation providers and emit provider indicators."""
    if not rep_ok:
        limitations.append("Reputation sources were not checked.")
        return 0, False, 0

    agg = aggregate_provider_results(ascii_host, reputation_outcome.provider_results)
    verdict = (
        reputation_outcome.verdict
        if (not reputation_outcome.provider_results and reputation_outcome.verdict)
        else agg.verdict
    )
    if agg.disagreement_note:
        limitations.append(agg.disagreement_note)
    for unavail in reputation_outcome.unavailable_providers:
        limitations.append(f"{unavail} was unavailable during this check.")

    flagged_sources = [p.provider for p in reputation_outcome.provider_results if p.verdict_raw != "no_match"]
    provider_label = ", ".join(flagged_sources) or "reputation provider"

    if verdict == "malicious_confirmed":
        floors_applied.append("F5")
        counted_groups.add(CorrelationGroup.PROVIDER_REPUTATION)
        indicators.append(
            Indicator(
                type="malicious_confirmed",
                group=CorrelationGroup.PROVIDER_REPUTATION,
                counted=True,
                severity="critical",
                evidence_snippet=ascii_host,
                explanation=f"Confirmed threat listing by {provider_label}.",
                source="provider",
            )
        )
        return 0, agg.provider_disagreement, 1

    if verdict == "suspicious":
        counted_groups.add(CorrelationGroup.PROVIDER_REPUTATION)
        indicators.append(
            Indicator(
                type="provider_suspicious",
                group=CorrelationGroup.PROVIDER_REPUTATION,
                counted=True,
                severity="high",
                evidence_snippet=ascii_host,
                explanation=(
                    f"Flagged as suspicious by {provider_label} "
                    "(below confirmed threshold; listings can occasionally be outdated or false positives)."
                ),
                source="provider",
            )
        )
        return 25, agg.provider_disagreement, 1

    limitations.append("Not listed in the sources checked; this is not verification that the site is genuine.")
    return 0, agg.provider_disagreement, 0


def _build_url_checks(
    now: datetime,
    lex_ok: bool,
    lexical_outcome: UrlLexicalOutcome,
    rep_ok: bool,
    reputation_outcome: ReputationOutcome,
    domain_age_outcome: DomainAgeOutcome,
) -> list[CheckResult]:
    """Construct §7.3.1 CheckResult telemetry entries for URL scans."""
    return [
        CheckResult(
            check_name="url_lexical",
            status=lexical_outcome.status,
            core=True,
            result_summary=f"{len(lexical_outcome.signals)} lexical flag(s)" if lex_ok else "Lexical URL check failed",
            provider="internal",
            error_code=lexical_outcome.error_code,
            checked_at=now if lex_ok else None,
        ),
        CheckResult(
            check_name="url_reputation",
            status=reputation_outcome.status,
            core=True,
            result_summary=(
                f"Verdict: {reputation_outcome.verdict or 'checked'}" if rep_ok else "Reputation sources unavailable"
            ),
            provider="aggregated",
            error_code=reputation_outcome.error_code,
            checked_at=now if rep_ok else None,
            details=(
                CheckDetails(provider_results=reputation_outcome.provider_results)
                if reputation_outcome.provider_results
                else None
            ),
        ),
        CheckResult(
            check_name="domain_age",
            status=domain_age_outcome.status,
            core=False,
            result_summary=(
                f"Domain age: {domain_age_outcome.domain_age_days} days"
                if domain_age_outcome.status == CheckStatus.COMPLETED
                and domain_age_outcome.domain_age_days is not None
                else "Domain age unavailable"
            ),
            provider="rdap",
            error_code=domain_age_outcome.error_code,
            checked_at=now if domain_age_outcome.status == CheckStatus.COMPLETED else None,
            details=CheckDetails(
                domain_age_days=domain_age_outcome.domain_age_days,
                registrar=domain_age_outcome.registrar,
            ),
        ),
    ]


def compute_url_decision(
    request_id: str,
    parsed_url: ParsedSafeURL,
    lexical_outcome: UrlLexicalOutcome,
    reputation_outcome: ReputationOutcome,
    domain_age_outcome: DomainAgeOutcome,
    rules_version: str = "r1.0",
    prompt_version: str = "p1.0",
    scoring_version: str = "s1.1",
) -> AnalysisResult:
    """Formal §7.5.5 dedicated URL scan scoring and decision procedure."""
    now = datetime.now(UTC)
    lex_ok = lexical_outcome.status == CheckStatus.COMPLETED
    rep_ok = reputation_outcome.status == CheckStatus.COMPLETED

    if not lex_ok and not rep_ok:
        raise AppError(
            status_code=503,
            code=ErrorCode.ANALYSIS_FAILED,
            message="URL analysis could not be completed right now. Please try again.",
        )

    limitations: list[str] = ["The page itself was not opened or inspected."]
    indicators: list[Indicator] = []
    counted_groups: set[CorrelationGroup] = set()
    floors_applied: list[str] = []

    lexical_score, strong_group_count = _score_url_lexical(
        lex_ok, lexical_outcome, indicators, counted_groups, limitations
    )
    age_score = _score_domain_age(domain_age_outcome, indicators, counted_groups, floors_applied, limitations)
    rep_score, provider_disagreement, strong_rep = _score_url_reputation(
        rep_ok, parsed_url.ascii_host, reputation_outcome, indicators, counted_groups, floors_applied, limitations
    )
    strong_group_count += strong_rep

    url_score = min(100, lexical_score + age_score + rep_score)
    floor_val = max((FLOOR_VALUES[f] for f in floors_applied), default=0)
    final_score = max(url_score, floor_val)
    caps_applied: list[str] = []

    final_score, qualifying_groups, gate_met = _evaluate_critical_gate(
        counted_groups,
        strong_group_count,
        final_score,
        "F5" in floors_applied,
        caps_applied,
    )

    overall_status = OverallStatus.COMPLETED if (lex_ok and rep_ok) else OverallStatus.PARTIAL
    reason: Literal["insufficient_content", "core_check_incomplete", "ai_inconclusive"] | None = None
    if overall_status == OverallStatus.PARTIAL and final_score < 25:
        final_score_out: int | None = None
        risk_level = RiskLevel.UNABLE_TO_ASSESS
        reason = "core_check_incomplete"
    else:
        final_score_out = final_score
        risk_level = risk_level_from_score(final_score)

    category = ScamCategory.PHISHING if (final_score_out or 0) >= 25 else ScamCategory.UNKNOWN
    verdict_note: str | None = None
    if risk_level == RiskLevel.UNABLE_TO_ASSESS:
        summary = get_unable_to_assess_summary("en")
    elif risk_level == RiskLevel.LOW:
        verdict_note = get_low_verdict_note(ScanType.URL, "en")
        summary = (
            "No major indicators were found in the URL checks performed. "
            "This website has not been verified as genuine."
        )
    else:
        summary = (
            f"Detected {risk_level.value}-level risk indicators for {parsed_url.ascii_host}. "
            "This is a risk indicator, not a guarantee."
        )

    checks = _build_url_checks(now, lex_ok, lexical_outcome, rep_ok, reputation_outcome, domain_age_outcome)

    return AnalysisResult(
        scan_id=None,
        request_id=request_id,
        scan_type=ScanType.URL,
        status=overall_status,
        reason=reason,
        risk_score=final_score_out,
        risk_level=risk_level,
        primary_category=category,
        language="en",
        summary=summary,
        verdict_note=verdict_note,
        score_breakdown=ScoreBreakdown(
            scoring_version=scoring_version,
            rule_score=url_score,
            ai_score=None,
            blend=None,
            floors_applied=floors_applied,
            caps_applied=caps_applied,
            disagreement=False,
            critical_gate_met=gate_met,
            signal_groups_counted=sorted(counted_groups, key=str),
            qualifying_group_count=len(qualifying_groups),
            provider_disagreement=provider_disagreement,
        ),
        indicators=indicators,
        recommendations=build_default_recommendations(risk_level, category, ScanType.URL),
        checks=checks,
        limitations=list(dict.fromkeys(limitations)),
        extracted_urls=[parsed_url.normalized_url],
        model_metadata=ModelMetadata(
            provider=None,
            model=None,
            prompt_version=prompt_version,
            rules_version=rules_version,
            scoring_version=scoring_version,
            timestamp=now,
        ),
    )
